<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Context\SiloResolver;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Idempotency\RequestFingerprint;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identity\AuthRef;
use SiloKit\Contracts\Identity\PersonDirectory;
use SiloKit\Contracts\Localization\LocaleRules;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Audit\AuditRecorder;

/**
 * The Hub's PERSON and PERSONA registry (contracts PersonDirectory; adoption track D38 T1.2).
 *
 * Every call resolves the caller's Silo context with a live membership check (an administrative
 * action, F7), refuses anyone but a service principal for PERSON operations (framework integration
 * §1: the integration, never the user), and asks Policy (resource `person` or `persona`; mutations are
 * sensitive, so allowed ones are audited too). The Hub change, its Hub audit record and its idempotency
 * record commit in one Hub transaction (rule idempotency.atomic-completion), so a retry or a concurrent
 * first sign-in with the same key replays the first result, and a reference already held by another
 * PERSON is refused by the Hub's primary key (rule identity.auth-ref-unique).
 *
 * Erasure (D68) is ordered here, in the same idempotent Hub transaction, by Core's PersonErasures; without it
 * (a directory built for module-auth's sign-in) orderErasure() refuses with ERASURE_UNAVAILABLE.
 */
final class PgPersonDirectory implements PersonDirectory
{
    private const ROLE = '/^[a-z][a-z0-9_]{1,63}$/D';

    /** @param \Closure(): \PDO $hub the Hub application connection (never the maintenance one) */
    public function __construct(
        private readonly \Closure $hub,
        private readonly SiloResolver $resolver,
        private readonly Authorization $authorization,
        private readonly Clock $clock,
        private readonly ?\SiloKit\Core\Identity\PersonErasures $erasures = null,
    ) {
    }

    public function findByAuthRef(AuthenticatedRequest $caller, AuthRef $ref): array
    {
        $this->service($caller, 'READ', 'person', null, ['provider' => $ref->provider]);
        $q = $this->pdo()->prepare('SELECT person_id FROM silokit_auth_refs WHERE provider = :provider AND subject = :subject');
        $q->execute(['provider' => $ref->provider, 'subject' => $ref->subject]);
        $personId = $q->fetchColumn();
        if ($personId === false) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'No PERSON has this authentication reference.');
        }

        return $this->person($this->pdo(), (string) $personId) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such PERSON.');
    }

    public function get(AuthenticatedRequest $caller, Id $personId): array
    {
        self::expect($personId, IdType::Person);
        $this->service($caller, 'READ', 'person', $personId->value, []);

        return $this->person($this->pdo(), $personId->value) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such PERSON.');
    }

    public function create(AuthenticatedRequest $caller, string $displayName, AuthRef $ref, IdempotencyKey $key): array
    {
        if (preg_match('/^.{1,200}$/Dsu', $displayName) !== 1) {
            throw ContractViolation::validation('A display name is 1–200 characters.');
        }
        $context = $this->service($caller, 'CREATE', 'person', null, ['provider' => $ref->provider], sensitive: true);

        return $this->idempotent($context, 'createPerson', $key, [], ['display_name' => $displayName, 'auth_ref' => $ref->toContract()],
            function (\PDO $pdo) use ($context, $displayName, $ref): array {
                $personId = Id::generate(IdType::Person)->value;
                $pdo->prepare("INSERT INTO silokit_persons (person_id, status, display_name) VALUES (:id, 'active', :name)")
                    ->execute(['id' => $personId, 'name' => $displayName]);
                $this->insertRef($pdo, $ref, $personId);
                $this->hubAudit($pdo, $context, 'CREATE', 'person', $personId, null, ['auth_ref_provider' => $ref->provider]);

                return $this->person($pdo, $personId);
            });
    }

    public function linkAuthRef(AuthenticatedRequest $caller, Id $personId, AuthRef $ref, string $reason, IdempotencyKey $key): array
    {
        self::expect($personId, IdType::Person);
        self::reason($reason);
        $context = $this->service($caller, 'UPDATE', 'person', $personId->value, ['provider' => $ref->provider], sensitive: true);

        return $this->idempotent($context, 'linkAuthRef', $key, ['person_id' => $personId->value], ['auth_ref' => $ref->toContract(), 'reason' => $reason],
            function (\PDO $pdo) use ($context, $personId, $ref, $reason): array {
                $status = $this->lockPerson($pdo, $personId->value);
                if ($status !== 'active') {
                    throw new SiloKitException(ErrorCode::InvalidTransition, "A {$status} PERSON gets no new sign-in.");
                }
                $q = $pdo->prepare('SELECT person_id FROM silokit_auth_refs WHERE provider = :provider AND subject = :subject');
                $q->execute(['provider' => $ref->provider, 'subject' => $ref->subject]);
                $holder = $q->fetchColumn();
                if ($holder === false) {
                    $this->insertRef($pdo, $ref, $personId->value);
                    $pdo->prepare('UPDATE silokit_persons SET updated_at = now() WHERE person_id = :id')->execute(['id' => $personId->value]);
                    $this->hubAudit($pdo, $context, 'UPDATE', 'person', $personId->value, $reason, ['linked_auth_ref_provider' => $ref->provider]);
                } elseif ($holder !== $personId->value) {
                    throw ContractViolation::validation('This authentication reference belongs to another PERSON.');
                } // already this PERSON's: changes nothing

                return $this->person($pdo, $personId->value);
            });
    }

    public function createPersona(AuthenticatedRequest $caller, Id $personId, string $role, array $attributes, IdempotencyKey $key): array
    {
        self::expect($personId, IdType::Person);
        if (preg_match(self::ROLE, $role) !== 1) {
            throw ContractViolation::validation('A PERSONA role is 2–64 lowercase letters, digits or underscores.');
        }
        foreach ($attributes as $name => $value) {
            if (!\is_string($name) || !(\is_string($value) || \is_bool($value) || \is_int($value))) {
                throw ContractViolation::validation('PERSONA attributes are named strings, booleans or integers.');
            }
        }
        $context = $this->service($caller, 'CREATE', 'persona', null, ['role' => $role], sensitive: true);

        return $this->idempotent($context, 'createPersona', $key, [], ['person_id' => $personId->value, 'role' => $role, 'attributes' => (object) $attributes],
            function (\PDO $pdo) use ($context, $personId, $role, $attributes): array {
                $status = $this->lockPerson($pdo, $personId->value);
                if ($status !== 'active') {
                    throw new SiloKitException(ErrorCode::InvalidTransition, "A {$status} PERSON gets no new PERSONA.");
                }
                $personaId = Id::generate(IdType::Persona)->value;
                $pdo->prepare("INSERT INTO silokit_personas (persona_id, person_id, silo_id, role, status, attributes)
                    VALUES (:id, :person, :silo, :role, 'active', :attributes::jsonb)")->execute([
                    'id' => $personaId, 'person' => $personId->value, 'silo' => $context->siloId->value, 'role' => $role,
                    'attributes' => json_encode((object) $attributes, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                ]);
                $this->hubAudit($pdo, $context, 'CREATE', 'persona', $personaId, null, ['person_id' => $personId->value, 'role' => $role]);

                return $this->personaRows($pdo, 'persona_id = :id', ['id' => $personaId])[0];
            });
    }

    public function personas(AuthenticatedRequest $caller, Id $personId): array
    {
        self::expect($personId, IdType::Person);
        $context = $this->resolver->resolve($caller, true);
        $this->authorization->authorize(new PolicyRequest($context, 'READ', 'persona', null, ['person_id' => $personId->value]));

        // The context Silo only: no Policy attribute widens a read across Silos here.
        return $this->personaRows($this->pdo(), 'person_id = :person AND silo_id = :silo', ['person' => $personId->value, 'silo' => $context->siloId->value]);
    }

    public function setPreferredLocale(AuthenticatedRequest $caller, Id $personId, ?string $locale, IdempotencyKey $key): array
    {
        self::expect($personId, IdType::Person);
        if ($locale !== null && LocaleRules::canonical($locale) !== $locale) {
            throw ContractViolation::validation('A preferred locale is stored canonical (language[-Script][-REGION]).');
        }
        $context = $this->service($caller, 'UPDATE', 'person', $personId->value, ['field' => 'preferred_locale'], sensitive: true);

        return $this->idempotent($context, 'setPreferredLocale', $key, ['person_id' => $personId->value], ['preferred_locale' => $locale],
            function (\PDO $pdo) use ($context, $personId, $locale): array {
                $status = $this->lockPerson($pdo, $personId->value);
                if ($status !== 'active') {
                    throw new SiloKitException(ErrorCode::InvalidTransition, "A {$status} PERSON's preferences are not changed.");
                }
                $pdo->prepare('UPDATE silokit_persons SET preferred_locale = :locale, updated_at = now() WHERE person_id = :id')
                    ->execute(['locale' => $locale, 'id' => $personId->value]);
                // Whether it is set, not which: personal data stays out of the audit chain.
                $this->hubAudit($pdo, $context, 'UPDATE', 'person', $personId->value, null, ['preferred_locale' => $locale === null ? 'cleared' : 'set']);

                return $this->person($pdo, $personId->value);
            });
    }

    public function orderErasure(AuthenticatedRequest $caller, Id $personId, string $retentionPlanRef, string $reason, IdempotencyKey $key): array
    {
        self::expect($personId, IdType::Person);
        self::reason($reason);
        $context = $this->service($caller, 'ERASE', 'person', $personId->value, [], sensitive: true);
        $erasures = $this->erasures ?? throw new SiloKitException(ErrorCode::ErasureUnavailable, 'PERSON erasure is not wired in this application.');

        return $this->idempotent($context, 'orderPersonErasure', $key, ['person_id' => $personId->value],
            ['retention_plan_ref' => $retentionPlanRef, 'reason' => $reason],
            fn (\PDO $pdo): array => $erasures->order($pdo, $context, $personId->value, $retentionPlanRef, $reason));
    }

    public function erasure(AuthenticatedRequest $caller, Id $personId): array
    {
        self::expect($personId, IdType::Person);
        $this->service($caller, 'READ', 'person', $personId->value, ['field' => 'erasure']);
        $found = $this->erasures?->erasure($this->pdo(), $personId->value);

        return $found ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'No erasure was ordered for this PERSON.');
    }

    public function placeLegalHold(AuthenticatedRequest $caller, Id $personId, string $holdRef, string $reason): array
    {
        return $this->hold($caller, $personId, $holdRef, $reason, true);
    }

    public function releaseLegalHold(AuthenticatedRequest $caller, Id $personId, string $holdRef, string $reason): array
    {
        return $this->hold($caller, $personId, $holdRef, $reason, false);
    }

    /** @return array<string, mixed> contracts identity/person-legal-hold */
    private function hold(AuthenticatedRequest $caller, Id $personId, string $holdRef, string $reason, bool $place): array
    {
        self::expect($personId, IdType::Person);
        self::reason($reason);
        if (trim($holdRef) === '' || mb_strlen($holdRef) > 200) {
            throw ContractViolation::validation('A hold reference is 1–200 characters.');
        }
        $context = $this->service($caller, $place ? 'HOLD' : 'RELEASE_HOLD', 'person', $personId->value, [], sensitive: true);
        $pdo = $this->pdo();
        $pdo->beginTransaction();
        try {
            $this->lockPerson($pdo, $personId->value);
            $now = $this->clock->now()->toString();
            if ($place) {
                $q = $pdo->prepare('INSERT INTO silokit_person_legal_holds (person_id, hold_ref, placed_at) VALUES (:p, :h, :at) ON CONFLICT DO NOTHING');
                $q->execute(['p' => $personId->value, 'h' => $holdRef, 'at' => $now]);
            } else {
                $q = $pdo->prepare('UPDATE silokit_person_legal_holds SET released_at = :at WHERE person_id = :p AND hold_ref = :h AND released_at IS NULL');
                $q->execute(['p' => $personId->value, 'h' => $holdRef, 'at' => $now]);
            }
            $r = $pdo->prepare('SELECT person_id, hold_ref, placed_at, released_at FROM silokit_person_legal_holds WHERE person_id = :p AND hold_ref = :h');
            $r->execute(['p' => $personId->value, 'h' => $holdRef]);
            $row = $r->fetch(\PDO::FETCH_ASSOC) ?: throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such legal hold.');
            if ($q->rowCount() === 1) { // a repeat changes nothing and records nothing
                $this->hubAudit($pdo, $context, $place ? 'HOLD' : 'RELEASE_HOLD', 'person', $personId->value, $reason, ['hold_ref' => $holdRef]);
            }
            $pdo->commit();
        } catch (\Throwable $e) {
            $this->rollBack($pdo);
            throw $e;
        }

        return ['person_id' => $row['person_id'], 'hold_ref' => $row['hold_ref'], 'placed_at' => self::ts($row['placed_at']),
            'released_at' => $row['released_at'] === null ? null : self::ts($row['released_at'])];
    }

    /** @param array<string, scalar|null> $attributes */
    private function service(AuthenticatedRequest $caller, string $action, string $resource, ?string $id, array $attributes, bool $sensitive = false): SiloContext
    {
        $context = $this->resolver->resolve($caller, true);
        if (!$context->principal->isService()) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Only an application service principal manages PERSONs.');
        }
        $this->authorization->authorize(new PolicyRequest($context, $action, $resource, $id, $attributes), $sensitive);

        return $context;
    }

    /**
     * Claim, effect, Hub audit and completion in one Hub transaction. A concurrent request with the same
     * key blocks on the record's primary key until this one commits, then replays it.
     *
     * @param array<string, string> $pathParams
     * @param callable(\PDO): array<string, mixed> $work
     * @return array<string, mixed>
     */
    private function idempotent(SiloContext $context, string $operation, IdempotencyKey $key, array $pathParams, mixed $body, callable $work): array
    {
        $principal = $context->principal->id()->value;
        $requestHash = RequestFingerprint::of($operation, (object) $pathParams, $body);
        $ids = ['principal' => $principal, 'operation' => $operation, 'key' => $key->hash()];
        $pdo = $this->pdo();
        $pdo->beginTransaction();
        try {
            $ins = $pdo->prepare("INSERT INTO silokit_hub_idempotency_records (principal_id, operation, key_hash, request_hash, status, result)
                VALUES (:principal, :operation, :key, :request, 'completed', '{}'::jsonb) ON CONFLICT DO NOTHING");
            $ins->execute($ids + ['request' => $requestHash]);
            if ($ins->rowCount() !== 1) {
                $q = $pdo->prepare('SELECT request_hash, result::text FROM silokit_hub_idempotency_records
                    WHERE principal_id = :principal AND operation = :operation AND key_hash = :key');
                $q->execute($ids);
                [$storedHash, $stored] = $q->fetch(\PDO::FETCH_NUM);
                $pdo->commit();
                if (!hash_equals($storedHash, $requestHash)) {
                    throw new SiloKitException(ErrorCode::IdempotencyConflict, 'This Idempotency-Key was used for a different request.');
                }

                $replay = json_decode($stored, true, flags: JSON_THROW_ON_ERROR);
                if (\is_array($replay['attributes'] ?? null)) {
                    $replay['attributes'] = (object) $replay['attributes']; // a JSON object, even when empty
                }

                return $replay;
            }
            $result = $work($pdo);
            $pdo->prepare('UPDATE silokit_hub_idempotency_records SET result = :result::jsonb
                WHERE principal_id = :principal AND operation = :operation AND key_hash = :key')
                ->execute($ids + ['result' => json_encode($result, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
            $pdo->commit();

            return $result;
        } catch (\PDOException $e) {
            $this->rollBack($pdo);
            if ($e->getCode() === '23505') { // unique_violation: the reference was taken meanwhile
                throw ContractViolation::validation('This authentication reference belongs to another PERSON.');
            }
            throw $e;
        } catch (\Throwable $e) {
            $this->rollBack($pdo);
            throw $e;
        }
    }

    private function insertRef(\PDO $pdo, AuthRef $ref, string $personId): void
    {
        $q = $pdo->prepare('INSERT INTO silokit_auth_refs (provider, subject, person_id) VALUES (:provider, :subject, :person) ON CONFLICT DO NOTHING');
        $q->execute(['provider' => $ref->provider, 'subject' => $ref->subject, 'person' => $personId]);
        if ($q->rowCount() !== 1) {
            throw ContractViolation::validation('This authentication reference belongs to another PERSON.');
        }
    }

    private function lockPerson(\PDO $pdo, string $personId): string
    {
        $q = $pdo->prepare('SELECT status FROM silokit_persons WHERE person_id = :id FOR UPDATE');
        $q->execute(['id' => $personId]);

        return (string) ($q->fetchColumn() ?: throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such PERSON.'));
    }

    /** @param array<string, mixed> $after ids and providers only: personal data stays out of the audit chain */
    private function hubAudit(\PDO $pdo, SiloContext $context, string $action, string $resource, string $id, ?string $reason, array $after): void
    {
        (new AuditRecorder(new PgHubAuditLog($pdo), $this->clock))->recordToStream(
            Scope::hub(), $context, $context->siloId, $action, $resource, $id, AuditResult::Success, $reason, null, $after);
    }

    /** @return array<string, mixed>|null contracts identity/person */
    private function person(\PDO $pdo, string $personId): ?array
    {
        $q = $pdo->prepare('SELECT person_id, status, display_name, preferred_locale, created_at, updated_at FROM silokit_persons WHERE person_id = :id');
        $q->execute(['id' => $personId]);
        $row = $q->fetch(\PDO::FETCH_ASSOC);
        if ($row === false) {
            return null;
        }
        $refs = $pdo->prepare('SELECT provider, subject FROM silokit_auth_refs WHERE person_id = :id ORDER BY provider, subject');
        $refs->execute(['id' => $personId]);

        return [
            'person_id' => $row['person_id'],
            'status' => $row['status'],
            'display_name' => $row['display_name'],
            'auth_refs' => $refs->fetchAll(\PDO::FETCH_ASSOC),
            'preferred_locale' => $row['preferred_locale'],
            'created_at' => self::ts($row['created_at']),
            'updated_at' => self::ts($row['updated_at']),
        ];
    }

    /**
     * @param array<string, string> $params
     * @return list<array<string, mixed>> contracts persona/persona
     */
    private function personaRows(\PDO $pdo, string $where, array $params): array
    {
        $q = $pdo->prepare("SELECT persona_id, person_id, silo_id, role, attributes::text AS attributes, status, membership_version, created_at, updated_at
            FROM silokit_personas WHERE {$where} ORDER BY created_at, persona_id");
        $q->execute($params);

        return array_map(static fn (array $r): array => [
            'persona_id' => $r['persona_id'],
            'person_id' => $r['person_id'],
            'silo_id' => $r['silo_id'],
            'role' => $r['role'],
            'attributes' => (object) json_decode($r['attributes'], true, flags: JSON_THROW_ON_ERROR),
            'status' => $r['status'],
            'membership_version' => (int) $r['membership_version'],
            'created_at' => self::ts($r['created_at']),
            'updated_at' => self::ts($r['updated_at']),
        ], $q->fetchAll(\PDO::FETCH_ASSOC));
    }

    private static function ts(string $value): string
    {
        return Timestamp::fromDateTime(new \DateTimeImmutable($value))->toString();
    }

    private static function expect(Id $id, IdType $type): void
    {
        if ($id->type !== $type) {
            throw ContractViolation::validation("Expected a {$type->value} id.");
        }
    }

    private static function reason(string $reason): void
    {
        if (preg_match('/^.{1,500}$/Dsu', $reason) !== 1 || trim($reason) === '') {
            throw ContractViolation::validation('A reason is 1–500 characters.');
        }
    }

    private function pdo(): \PDO
    {
        return ($this->hub)();
    }

    private function rollBack(\PDO $pdo): void
    {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
    }
}
