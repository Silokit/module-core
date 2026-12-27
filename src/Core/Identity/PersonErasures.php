<?php

declare(strict_types=1);

namespace SiloKit\Core\Identity;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\HubWork;
use SiloKit\Contracts\Database\SiloWork;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identity\ErasureAddresses;
use SiloKit\Contracts\Identity\ErasureRules;
use SiloKit\Contracts\Identity\ErasureSubject;
use SiloKit\Contracts\Identity\PersonEraser;
use SiloKit\Contracts\Identity\PersonFinancialPosition;
use SiloKit\Contracts\Identity\ProvidesPersonErasers;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Module\ModuleClass;
use SiloKit\Core\Module\Registry;

/**
 * Erasing a PERSON (D68; rule identity.erasure). order() runs inside the PERSON directory's idempotent Hub
 * transaction: the guards, then the erasure, a Hub tombstone and one person_data tombstone per Silo where the PERSON
 * holds or held a PERSONA, the PERSONAs revoked and the PERSON `erased`, audited, PersonErasureOrdered. apply() runs
 * every registered eraser for each unapplied tombstone: Hub erasers in one Hub unit of work that also marks the Hub
 * tombstone applied; Silo erasers in that Silo's unit of work, after which the Hub tombstone is marked applied (the
 * tombstone lives in the Hub, so the two commits are separate; erasers are idempotent, so a crash between them only
 * runs them again). An erasure whose tombstones are all applied becomes `applied` (PersonErased).
 *
 * Erasers come from Core (CorePersonEraser), from module extensions implementing ProvidesPersonErasers, and from
 * the application (register()). A module whose manifest declares personal_data without an eraser makes order()
 * refuse with ERASURE_UNAVAILABLE. Money guards come from extensions implementing PersonFinancialPosition.
 */
final class PersonErasures
{
    private const PRODUCER = 'module-core';

    /** @var list<PersonEraser> */
    private array $erasers = [];

    /**
     * @param \Closure(SiloContext, SiloId): SiloContext $contextIn the caller's context moved to another Silo (its connection)
     */
    public function __construct(
        private readonly Registry $modules,
        private readonly \Closure $contextIn,
        private readonly SiloWork $work,
        private readonly HubWork $hubWork,
        private readonly Clock $clock,
        private readonly ?SecuritySignals $signals = null,
    ) {
        $this->erasers[] = new CorePersonEraser();
        foreach ($modules->entries() as ['extension' => $extension]) {
            if ($extension instanceof ProvidesPersonErasers) {
                foreach ($extension->personErasers() as $eraser) {
                    $this->register($eraser);
                }
            }
        }
    }

    /** An application's eraser (D53 T10; the bundle registers services tagged silokit.person_eraser). */
    public function register(PersonEraser $eraser): void
    {
        if (!\in_array($eraser->scope(), [PersonEraser::HUB, PersonEraser::SILO, PersonEraser::HUB_FINAL], true)) {
            throw new \InvalidArgumentException('An eraser is of Hub, Silo or final Hub scope.');
        }
        foreach ($this->erasers as $e) {
            if ($e->name() === $eraser->name() && $e->scope() === $eraser->scope()) {
                throw new \InvalidArgumentException("Eraser {$eraser->name()} is already registered.");
            }
        }
        $this->erasers[] = $eraser;
    }

    /**
     * The order, inside the caller's Hub transaction (PgPersonDirectory's idempotent work).
     *
     * @return array<string, mixed> contracts identity/erasure
     */
    public function order(\PDO $pdo, SiloContext $context, string $personId, string $retentionPlanRef, string $reason): array
    {
        $this->requireErasers();
        $positions = $this->positions();
        $q = $pdo->prepare('SELECT status FROM silokit_persons WHERE person_id = :id FOR UPDATE');
        $q->execute(['id' => $personId]);
        $status = $q->fetchColumn();
        if ($status === false) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such PERSON.');
        }
        self::guard('person_not_erased', $status !== 'erased');
        $silos = $this->personasBySilo($pdo, $personId);
        $contexts = [];
        foreach (array_keys($silos) as $silo) {
            $contexts[$silo] = ($this->contextIn)($context, SiloId::of($silo));
        }
        foreach (['no_unsettled_funds' => 'hasUnsettledFundsFor', 'no_open_disputes' => 'hasOpenDisputesFor'] as $guard => $ask) {
            foreach ($silos as $silo => $personas) {
                foreach ($positions as $position) {
                    self::guard($guard, !$position->{$ask}($contexts[$silo], array_map(static fn (string $p): Id => Id::of(IdType::Persona, $p), $personas)));
                }
            }
        }
        $holds = $pdo->prepare('SELECT 1 FROM silokit_person_legal_holds WHERE person_id = :p AND released_at IS NULL LIMIT 1');
        $holds->execute(['p' => $personId]);
        $siloHold = false;
        if ($silos !== []) {
            $s = $pdo->prepare('SELECT 1 FROM silokit_legal_holds WHERE released_at IS NULL AND silo_id = ANY(CAST(:s AS text[])) LIMIT 1');
            $s->execute(['s' => '{' . implode(',', array_keys($silos)) . '}']);
            $siloHold = $s->fetchColumn() !== false;
        }
        self::guard('no_legal_holds', $holds->fetchColumn() === false && !$siloHold);
        self::guard('retention_plan', trim($retentionPlanRef) !== '' && mb_strlen($retentionPlanRef) <= 200);

        $now = $this->clock->now()->toString();
        $tx = \SiloKit\Core\Postgres\PgHubWork::transactionOn($pdo, $this->clock);
        $hubTombstone = Id::generate(IdType::Tombstone)->value;
        $siloTombstones = [];
        foreach (array_keys($silos) as $silo) {
            $siloTombstones[$silo] = Id::generate(IdType::Tombstone)->value;
        }
        $ids = [$hubTombstone, ...array_values($siloTombstones)];
        $auditId = $tx->audit()->record($context, 'ERASE', 'person', $personId, AuditResult::Success, $reason, ['status' => $status],
            ['status' => 'erased', 'retention_plan_ref' => $retentionPlanRef, 'tombstone_ids' => $ids, 'personas_revoked' => \count(array_merge([], ...array_values($silos)))]);
        $pdo->prepare('INSERT INTO silokit_person_erasures (person_id, retention_plan_ref, ordered_at) VALUES (:p, :plan, :at)')
            ->execute(['p' => $personId, 'plan' => $retentionPlanRef, 'at' => $now]);
        $pdo->prepare('INSERT INTO silokit_person_tombstones (tombstone_id, person_id, retention_plan_ref, recorded_at, audit_id) VALUES (:t, :p, :plan, :at, :a)')
            ->execute(['t' => $hubTombstone, 'p' => $personId, 'plan' => $retentionPlanRef, 'at' => $now, 'a' => $auditId]);
        $insert = $pdo->prepare("INSERT INTO silokit_tombstones (tombstone_id, silo_id, subject_type, subject_ref, instruction, retention_plan_ref, recorded_at, audit_id)
            VALUES (:t, :s, 'person_data', :p, 'erase', :plan, :at, :a)");
        foreach ($siloTombstones as $silo => $t) {
            $insert->execute(['t' => $t, 's' => $silo, 'p' => $personId, 'plan' => $retentionPlanRef, 'at' => $now, 'a' => $auditId]);
        }
        $pdo->prepare("UPDATE silokit_personas SET status = 'revoked', membership_version = membership_version + 1, updated_at = now()
            WHERE person_id = :p AND status <> 'revoked'")->execute(['p' => $personId]);
        $pdo->prepare("UPDATE silokit_persons SET status = 'erased', updated_at = now() WHERE person_id = :p")->execute(['p' => $personId]);
        $tx->outbox()->add($this->event($context, 'PersonErasureOrdered', $personId, 1, ['person_id' => $personId, 'tombstone_ids' => $ids]));

        return $this->erasure($pdo, $personId) ?? throw new \LogicException('The erasure was just written.');
    }

    /** @return array<string, mixed>|null contracts identity/erasure */
    public function erasure(\PDO $pdo, string $personId): ?array
    {
        $q = $pdo->prepare('SELECT person_id, retention_plan_ref, ordered_at, applied_at FROM silokit_person_erasures WHERE person_id = :p');
        $q->execute(['p' => $personId]);
        $e = $q->fetch(\PDO::FETCH_ASSOC);
        if ($e === false) {
            return null;
        }
        $t = $pdo->prepare("SELECT tombstone_id, 'hub' AS scope, NULL AS silo_id, applied_at, 0 AS o FROM silokit_person_tombstones WHERE person_id = :p
            UNION ALL SELECT tombstone_id, 'silo', silo_id, applied_at, 1 FROM silokit_tombstones WHERE subject_type = 'person_data' AND subject_ref = :p2
            ORDER BY o, silo_id");
        $t->execute(['p' => $personId, 'p2' => $personId]);
        $tombstones = array_map(static fn (array $r): array => ['tombstone_id' => $r['tombstone_id'], 'scope' => $r['scope'], 'silo_id' => $r['silo_id'],
            'applied_at' => self::ts($r['applied_at'])], $t->fetchAll(\PDO::FETCH_ASSOC));

        return ['person_id' => $e['person_id'], // `applied` once the final Hub step has run too (phones erased last), not only every tombstone.
            'status' => $e['applied_at'] === null ? 'ordered' : ErasureRules::status($tombstones), 'tombstone_ids' => array_column($tombstones, 'tombstone_id'),
            'tombstones' => $tombstones, 'retention_plan_ref' => $e['retention_plan_ref'], 'ordered_at' => self::ts($e['ordered_at']),
            'applied_at' => self::ts($e['applied_at'])];
    }

    /**
     * Applies every unapplied tombstone, then completes erasures whose tombstones are all applied and signals overdue
     * ones. A failing eraser leaves its tombstone for the next run. Safe to repeat.
     *
     * @return array{applied: int, failed: int, completed: int}
     */
    public function apply(SiloContext $operator): array
    {
        $pending = $this->hubWork->run($operator, static fn (WorkTransaction $tx): array => [
            $tx->connection()->query('SELECT t.tombstone_id, t.person_id, t.retention_plan_ref FROM silokit_person_tombstones t
                WHERE t.applied_at IS NULL ORDER BY t.recorded_at, t.tombstone_id')->fetchAll(\PDO::FETCH_ASSOC),
            $tx->connection()->query("SELECT t.tombstone_id, t.subject_ref AS person_id, t.silo_id, t.retention_plan_ref, s.status AS silo_status
                FROM silokit_tombstones t JOIN silokit_silos s ON s.silo_id = t.silo_id
                WHERE t.subject_type = 'person_data' AND t.applied_at IS NULL ORDER BY t.recorded_at, t.silo_id, t.tombstone_id")->fetchAll(\PDO::FETCH_ASSOC),
        ]);
        [$applied, $failed] = [0, 0];
        foreach ($pending[0] as $t) {
            try {
                $this->applyHub($operator, $t, true);
                ++$applied;
            } catch (\Throwable) {
                ++$failed;
            }
        }
        foreach ($pending[1] as $t) {
            try {
                $this->applySilo($operator, $t, true);
                ++$applied;
            } catch (\Throwable) {
                ++$failed;
            }
        }

        return ['applied' => $applied, 'failed' => $failed, 'completed' => $this->complete($operator)];
    }

    /** Spec 9.3, after a Silo restore: every person_data tombstone of the Silo is applied again. @return int tombstones re-applied */
    public function reapplySilo(SiloContext $operator, SiloId $siloId): int
    {
        $rows = $this->hubWork->run($operator, static function (WorkTransaction $tx) use ($siloId): array {
            $q = $tx->connection()->prepare("SELECT t.tombstone_id, t.subject_ref AS person_id, t.silo_id, t.retention_plan_ref, t.applied_at, s.status AS silo_status
                FROM silokit_tombstones t JOIN silokit_silos s ON s.silo_id = t.silo_id
                WHERE t.subject_type = 'person_data' AND t.silo_id = :s ORDER BY t.recorded_at, t.tombstone_id");
            $q->execute(['s' => $siloId->value]);

            return $q->fetchAll(\PDO::FETCH_ASSOC);
        });
        foreach ($rows as $t) {
            $this->applySilo($operator, $t, $t['applied_at'] === null);
        }

        return \count($rows);
    }

    /** After a Hub restore, before it takes traffic: every Hub tombstone is applied again. @return int tombstones re-applied */
    public function reapplyHub(SiloContext $operator): int
    {
        $rows = $this->hubWork->run($operator, static fn (WorkTransaction $tx): array => $tx->connection()->query(
            'SELECT tombstone_id, person_id, retention_plan_ref, applied_at FROM silokit_person_tombstones ORDER BY recorded_at, tombstone_id')->fetchAll(\PDO::FETCH_ASSOC));
        foreach ($rows as $t) {
            $this->applyHub($operator, $t, $t['applied_at'] === null);
        }
        $finished = $this->hubWork->run($operator, static fn (WorkTransaction $tx): array => $tx->connection()->query(
            'SELECT t.tombstone_id, t.person_id, t.retention_plan_ref FROM silokit_person_tombstones t
             JOIN silokit_person_erasures e ON e.person_id = t.person_id WHERE e.applied_at IS NOT NULL ORDER BY t.person_id')->fetchAll(\PDO::FETCH_ASSOC));
        foreach ($finished as $t) {
            $this->hubWork->run($operator, fn (WorkTransaction $tx) => $this->runErasers($tx, $operator, self::hubSubject($t), PersonEraser::HUB_FINAL));
        }

        return \count($rows);
    }

    /** @param array<string, mixed> $t */
    private function applyHub(SiloContext $operator, array $t, bool $mark): void
    {
        $this->hubWork->run($operator, function (WorkTransaction $tx) use ($operator, $t, $mark): void {
            $this->runErasers($tx, $operator, self::hubSubject($t), PersonEraser::HUB);
            if ($mark) {
                $tx->connection()->prepare('UPDATE silokit_person_tombstones SET applied_at = :at WHERE tombstone_id = :t AND applied_at IS NULL')
                    ->execute(['at' => $this->clock->now()->toString(), 't' => $t['tombstone_id']]);
            }
        });
    }

    /** @param array<string, mixed> $t */
    private function applySilo(SiloContext $operator, array $t, bool $mark): void
    {
        $silo = SiloId::of($t['silo_id']);
        // A deleted Silo's data went with it (its own tombstone); nothing is left to erase there.
        if ($t['silo_status'] !== 'deleted') {
            $personas = $this->hubWork->run($operator, function (WorkTransaction $tx) use ($t): array {
                return $this->personasBySilo($tx->connection(), $t['person_id'])[$t['silo_id']] ?? [];
            });
            $subject = new ErasureSubject(Id::of(IdType::Person, $t['person_id']), Id::of(IdType::Tombstone, $t['tombstone_id']), PersonEraser::SILO, $silo,
                array_map(static fn (string $p): Id => Id::of(IdType::Persona, $p), $personas), $t['retention_plan_ref'],
                $this->addresses($operator, Id::of(IdType::Person, $t['person_id'])));
            $context = ($this->contextIn)($operator, $silo);
            $this->work->run($context, fn (WorkTransaction $tx) => $this->runErasers($tx, $context, $subject, PersonEraser::SILO));
        }
        if ($mark) {
            $this->hubWork->run($operator, function (WorkTransaction $tx) use ($t): void {
                $tx->connection()->prepare('UPDATE silokit_tombstones SET applied_at = :at WHERE tombstone_id = :t AND applied_at IS NULL')
                    ->execute(['at' => $this->clock->now()->toString(), 't' => $t['tombstone_id']]);
            });
        }
    }

    private function runErasers(WorkTransaction $tx, SiloContext $context, ErasureSubject $subject, string $scope): void
    {
        foreach ($this->erasers as $eraser) {
            if ($eraser->scope() !== $scope) {
                continue;
            }
            $report = $eraser->erase($tx, $subject)->toContract($subject);
            $tx->audit()->record($context, 'ERASE', 'tombstone', $subject->tombstoneId->value, AuditResult::Success, $eraser->name(), null, $report);
        }
    }

    /** Erasures with every tombstone applied become `applied`; open ones past a day are signalled once. */
    private function complete(SiloContext $operator): int
    {
        $ready = $this->hubWork->run($operator, static fn (WorkTransaction $tx): array => $tx->connection()->query(
            "SELECT t.tombstone_id, t.person_id, t.retention_plan_ref FROM silokit_person_erasures e
             JOIN silokit_person_tombstones t ON t.person_id = e.person_id AND t.applied_at IS NOT NULL WHERE e.applied_at IS NULL
                AND NOT EXISTS (SELECT 1 FROM silokit_tombstones s WHERE s.subject_type = 'person_data' AND s.subject_ref = e.person_id AND s.applied_at IS NULL)
             ORDER BY e.person_id")->fetchAll(\PDO::FETCH_ASSOC));
        $done = 0;
        foreach ($ready as $t) {
            // The final Hub step (phones erased last), then `applied`, in one Hub unit of work; a failure leaves it open.
            try {
                $done += $this->hubWork->run($operator, function (WorkTransaction $tx) use ($operator, $t): int {
                    $pdo = $tx->connection();
                    $lock = $pdo->prepare('SELECT 1 FROM silokit_person_erasures WHERE person_id = :p AND applied_at IS NULL FOR UPDATE');
                    $lock->execute(['p' => $t['person_id']]);
                    if ($lock->fetchColumn() === false) {
                        return 0;
                    }
                    $this->runErasers($tx, $operator, self::hubSubject($t), PersonEraser::HUB_FINAL);
                    $now = $this->clock->now();
                    $pdo->prepare('UPDATE silokit_person_erasures SET applied_at = :at WHERE person_id = :p')->execute(['at' => $now->toString(), 'p' => $t['person_id']]);
                    $tx->audit()->record($operator, 'ERASE', 'person', $t['person_id'], AuditResult::Success, 'applied', null, ['status' => 'applied']);
                    $tx->outbox()->add($this->event($operator, 'PersonErased', $t['person_id'], 2, ['person_id' => $t['person_id'], 'applied_at' => $now->toString()]));

                    return 1;
                });
            } catch (\Throwable) {
                // left open: signalled once it is overdue
            }
        }

        $this->hubWork->run($operator, function (WorkTransaction $tx): void {
            $pdo = $tx->connection();
            $now = $this->clock->now();
            $late = $pdo->prepare('SELECT person_id FROM silokit_person_erasures WHERE applied_at IS NULL AND overdue_signalled_at IS NULL
                AND ordered_at <= :before ORDER BY person_id FOR UPDATE');
            $late->execute(['before' => Timestamp::fromDateTime($now->value->modify('-' . ErasureRules::OVERDUE_SECONDS . ' seconds'))->toString()]);
            foreach ($late->fetchAll(\PDO::FETCH_COLUMN) as $personId) {
                $this->signals?->observe(ErasureRules::OVERDUE_SIGNAL, null, ['person_id' => $personId]);
                $pdo->prepare('UPDATE silokit_person_erasures SET overdue_signalled_at = :at WHERE person_id = :p')->execute(['at' => $now->toString(), 'p' => $personId]);
            }
        });

        return $done;
    }

    /** @param array<string, mixed> $t a Hub tombstone row */
    private static function hubSubject(array $t): ErasureSubject
    {
        return new ErasureSubject(Id::of(IdType::Person, $t['person_id']), Id::of(IdType::Tombstone, $t['tombstone_id']), PersonEraser::HUB, null, [],
            $t['retention_plan_ref']);
    }

    /**
     * The PERSON's addresses for Silo erasers (D68, phones erased last), from every extension implementing
     * ErasureAddresses (module-auth). Never stored or logged.
     *
     * @return list<\SiloKit\Contracts\Communications\Recipient>
     */
    private function addresses(SiloContext $operator, Id $personId): array
    {
        $out = [];
        foreach ($this->modules->entries() as ['extension' => $extension]) {
            if ($extension instanceof ErasureAddresses) {
                array_push($out, ...$extension->erasureAddresses($operator, $personId));
            }
        }

        return $out;
    }

    private function requireErasers(): void
    {
        foreach ($this->modules->entries() as ['manifest' => $m, 'extension' => $extension]) {
            if ($m->personalData && (!$extension instanceof ProvidesPersonErasers || $extension->personErasers() === [])) {
                throw new SiloKitException(ErrorCode::ErasureUnavailable, "Module {$m->name} keeps personal data but registers no eraser.");
            }
        }
    }

    /** @return list<PersonFinancialPosition> */
    private function positions(): array
    {
        $positions = [];
        $money = false;
        foreach ($this->modules->entries() as ['manifest' => $m, 'extension' => $extension]) {
            $money = $money || $m->class === ModuleClass::MandatoryWhenMoneyEnabled;
            if ($extension instanceof PersonFinancialPosition) {
                $positions[] = $extension;
            }
        }
        if ($money && $positions === []) {
            throw new SiloKitException(ErrorCode::FinancialEnforcementUnavailable, 'Cannot verify a PERSON\'s funds or disputes: no financial position is available.');
        }

        return $positions;
    }

    /** @return array<string, list<string>> Silo id => the PERSON's PERSONA ids there, every status, by Silo id */
    private function personasBySilo(\PDO $pdo, string $personId): array
    {
        $q = $pdo->prepare('SELECT silo_id, persona_id FROM silokit_personas WHERE person_id = :p ORDER BY silo_id, persona_id');
        $q->execute(['p' => $personId]);
        $out = [];
        foreach ($q->fetchAll(\PDO::FETCH_ASSOC) as $r) {
            $out[$r['silo_id']][] = $r['persona_id'];
        }

        return $out;
    }

    private static function guard(string $guard, bool $holds): void
    {
        if (!$holds) {
            throw new SiloKitException(ErrorCode::InvalidTransition, "Guard '{$guard}' failed.");
        }
    }

    /** @param array<string, mixed> $data */
    private function event(SiloContext $context, string $type, string $personId, int $sequence, array $data): EventEnvelope
    {
        return new EventEnvelope(Id::generate(IdType::Event), $type, 1, Scope::hub(), 'person', $personId, $sequence, $this->clock->now(),
            self::PRODUCER, $context->correlationId, null, $context->requestId, $data);
    }

    private static function ts(?string $value): ?string
    {
        return $value === null ? null : Timestamp::fromDateTime(new \DateTimeImmutable($value))->toString();
    }
}
