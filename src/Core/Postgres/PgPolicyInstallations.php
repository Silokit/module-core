<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use Composer\Semver\Comparator;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyInstallations;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Change\SensitiveChanges;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Idempotency\IdempotentExecutor;
use SiloKit\Core\Policy\PolicyDocument;

/**
 * A Silo's Policy documents through `security_policy` sensitive changes (contracts PolicyInstallations;
 * rule policy.install; lifecycle policy-document).
 *
 * propose() checks the document, then opens a change whose proposed after-state is the document's id,
 * version and RFC 8785 digest, so an approval covers exactly that document. activate() asks
 * SensitiveChanges whether that change is authorized for that digest (the approver is never the
 * proposer, rule change.digest), re-checks the stored document against its digest and the version
 * against the active one, then supersedes the active document and activates the new one in one Silo
 * transaction, and reports the change executed. Policy actions (resource `policy`): PROPOSE, ACTIVATE,
 * REJECT, READ.
 *
 * A Silo's first document is a platform operator's setup step, outside this class: a Silo with no
 * active document denies everything, including PROPOSE. Documents seeded before Silo migration 0005
 * have no installation record; they are reported without a change (change_id null), and replacing
 * them through propose() gives the Silo a full record.
 */
final class PgPolicyInstallations implements PolicyInstallations
{
    private const SEMVER = '/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/D';
    private const COLUMNS = "policy_id, silo_id, version, document::text AS document, active, status, document_digest, change_id, supersedes_policy_id,
        proposed_by, reason, proposed_at, activated_at, closed_at, created_at";

    public function __construct(
        private readonly SiloTransaction $tx,
        private readonly SensitiveChanges $changes,
        private readonly Authorization $authorization,
    ) {
    }

    public function propose(SiloContext $context, string $version, array $rules, string $reason, IdempotencyKey $key): array
    {
        if (preg_match(self::SEMVER, $version) !== 1) {
            throw ContractViolation::validation('A Policy version is semver.');
        }
        if (preg_match('/^.{1,500}$/Dsu', $reason) !== 1 || trim($reason) === '') {
            throw ContractViolation::validation('A reason is 1–500 characters.');
        }
        $this->authorization->authorize(new PolicyRequest($context, 'PROPOSE', 'policy', null, ['version' => $version]), sensitive: true);

        return (new IdempotentExecutor(new PgIdempotencyStore($this->tx, $context)))->run(Scope::silo($context->siloId), $context->principal->id()->value, 'installPolicy', $key->value,
            new \stdClass(), ['version' => $version, 'rules' => $rules, 'reason' => $reason],
            function () use ($context, $version, $rules, $reason): array {
                $policyId = Id::generate(IdType::Policy)->value;
                $document = ['policy_id' => $policyId, 'version' => $version, 'silo_id' => $context->siloId->value, 'rules' => array_values($rules)];
                PolicyDocument::fromContract($document); // every rule well formed, or nothing is proposed
                $active = $this->activeRow($context);
                if ($active !== null && !Comparator::greaterThan($version, $active['version'])) {
                    throw ContractViolation::validation("Version {$version} is not above the active {$active['version']}.");
                }
                $digest = CanonicalJson::digest($document);
                $change = $this->changes->propose($context, [
                    'type' => 'security_policy',
                    'proposed_after_state' => self::afterState($policyId, $version, $digest),
                    'rollback_strategy' => 'Propose the previous document again as a higher version.',
                ], $active === null ? [] : ['active_policy_id' => $active['policy_id'], 'active_version' => $active['version']]);

                $this->tx->run($context, static fn (\PDO $pdo) => $pdo->prepare("INSERT INTO silokit_policy_documents
                        (silo_id, policy_id, version, document, active, status, document_digest, change_id, proposed_by, reason, proposed_at)
                    VALUES (:silo, :id, :version, :document::jsonb, false, 'proposed', :digest, :change, :by, :reason, now())")->execute([
                    'silo' => $context->siloId->value, 'id' => $policyId, 'version' => $version, 'digest' => $digest,
                    'document' => json_encode($document, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                    'change' => $change['change_id'], 'by' => $context->principal->id()->value, 'reason' => $reason,
                ]));

                return $this->installation($context, Id::of(IdType::Policy, $policyId));
            });
    }

    public function activate(SiloContext $context, Id $policyId): array
    {
        $row = $this->row($context, $policyId);
        $this->authorization->authorize(new PolicyRequest($context, 'ACTIVATE', 'policy', $policyId->value, ['version' => $row['version']]), sensitive: true);
        if ($row['status'] !== 'proposed') {
            throw new SiloKitException(ErrorCode::InvalidTransition, 'Only a proposed Policy document is activated.');
        }
        $document = json_decode($row['document'], true, flags: JSON_THROW_ON_ERROR);
        if (!hash_equals($row['document_digest'], CanonicalJson::digest($document))) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'The stored document is not the one proposed.');
        }
        $changeId = Id::of(IdType::Change, $row['change_id']);
        $proposal = SensitiveChanges::digest(self::afterState($row['policy_id'], $row['version'], $row['document_digest']));
        if (!$this->changes->approved($context, $changeId, 'security_policy', $proposal)) { // fails closed
            throw new SiloKitException(ErrorCode::PolicyDenied, 'The change for this document is not approved.');
        }

        $this->changes->advance($context, $changeId, 'executing', $proposal);
        try {
            $this->tx->run($context, function (\PDO $pdo) use ($row): void {
                $active = $pdo->query('SELECT policy_id, version FROM silokit_policy_documents WHERE active FOR UPDATE')->fetch(\PDO::FETCH_ASSOC) ?: null;
                if ($active !== null && !Comparator::greaterThan($row['version'], $active['version'])) {
                    throw new SiloKitException(ErrorCode::InvalidTransition, "Version {$row['version']} is not above the active {$active['version']}.");
                }
                if ($active !== null) {
                    $pdo->prepare("UPDATE silokit_policy_documents SET active = false, status = 'superseded', closed_at = now(),
                        activated_at = COALESCE(activated_at, created_at) WHERE policy_id = :id")->execute(['id' => $active['policy_id']]);
                }
                $u = $pdo->prepare("UPDATE silokit_policy_documents SET active = true, status = 'active', activated_at = now(), supersedes_policy_id = :old
                    WHERE policy_id = :id AND status = 'proposed'");
                $u->execute(['id' => $row['policy_id'], 'old' => $active['policy_id'] ?? null]);
                if ($u->rowCount() !== 1) {
                    throw new SiloKitException(ErrorCode::ConcurrencyConflict, 'The document changed meanwhile.');
                }
            });
        } catch (\Throwable $e) {
            $this->changes->advance($context, $changeId, 'failed', null, 'Activation failed: ' . ($e instanceof SiloKitException ? $e->errorCode->value : 'error'));

            throw $e;
        }
        $this->changes->advance($context, $changeId, 'verifying');
        $installation = $this->installation($context, $policyId);
        $this->changes->advance($context, $changeId, 'audited', null, "Active: {$installation['policy_id']} {$installation['version']}");

        return $installation;
    }

    public function reject(SiloContext $context, Id $policyId, string $reason): array
    {
        if (trim($reason) === '') {
            throw ContractViolation::validation('A rejection records a reason.');
        }
        $row = $this->row($context, $policyId);
        $this->authorization->authorize(new PolicyRequest($context, 'REJECT', 'policy', $policyId->value), sensitive: true);
        $changeId = Id::of(IdType::Change, (string) $row['change_id']);
        if ($row['status'] !== 'proposed') {
            throw new SiloKitException(ErrorCode::InvalidTransition, 'Only a proposed Policy document is rejected.');
        }
        // The change first (it is a decision: APPROVE on the change), so a refusal leaves both records as
        // they were; if the document's update then fails, a retry finds the change rejected and finishes.
        if ($this->changes->change($context, $changeId)['stage'] === 'proposed') {
            $this->changes->reject($context, $changeId, $reason);
        }
        $this->tx->run($context, static fn (\PDO $pdo) => $pdo->prepare("UPDATE silokit_policy_documents SET status = 'rejected', closed_at = now()
            WHERE policy_id = :id AND status = 'proposed'")->execute(['id' => $policyId->value]));

        return $this->installation($context, $policyId);
    }

    public function active(SiloContext $context): ?array
    {
        $this->authorization->authorize(new PolicyRequest($context, 'READ', 'policy', null));
        $row = $this->activeRow($context);

        return $row === null ? null : self::toContract($row);
    }

    public function installation(SiloContext $context, Id $policyId): array
    {
        $this->authorization->authorize(new PolicyRequest($context, 'READ', 'policy', $policyId->value));

        return self::toContract($this->row($context, $policyId));
    }

    /** @return array<string, string> */
    private static function afterState(string $policyId, string $version, string $digest): array
    {
        return ['policy_id' => $policyId, 'version' => $version, 'document_digest' => $digest];
    }

    /** @return array<string, mixed>|null */
    private function activeRow(SiloContext $context): ?array
    {
        return $this->tx->run($context, static fn (\PDO $pdo): ?array =>
            $pdo->query('SELECT ' . self::COLUMNS . ' FROM silokit_policy_documents WHERE active')->fetch(\PDO::FETCH_ASSOC) ?: null);
    }

    /** @return array<string, mixed> */
    private function row(SiloContext $context, Id $policyId): array
    {
        if ($policyId->type !== IdType::Policy) {
            throw ContractViolation::validation('A Policy id is required.');
        }
        $row = $this->tx->run($context, static function (\PDO $pdo) use ($policyId): array|false {
            $q = $pdo->prepare('SELECT ' . self::COLUMNS . ' FROM silokit_policy_documents WHERE policy_id = :id');
            $q->execute(['id' => $policyId->value]);

            return $q->fetch(\PDO::FETCH_ASSOC);
        });

        return $row ?: throw new SiloKitException(ErrorCode::ResourceNotFound, 'No such Policy document in this Silo.');
    }

    /** @param array<string, mixed> $r @return array<string, mixed> contracts policy/installation */
    private static function toContract(array $r): array
    {
        $ts = static fn (?string $v): ?string => $v === null ? null : Timestamp::fromDateTime(new \DateTimeImmutable($v))->toString();
        $seeded = $r['change_id'] === null; // installed before Silo migration 0005

        return [
            'policy_id' => $r['policy_id'],
            'silo_id' => $r['silo_id'],
            'version' => $r['version'],
            'status' => $r['status'] ?? ($r['active'] ? 'active' : 'superseded'),
            'document_digest' => $r['document_digest'] ?? CanonicalJson::digest(json_decode($r['document'], true, flags: JSON_THROW_ON_ERROR)),
            'change_id' => $r['change_id'],
            'supersedes_policy_id' => $r['supersedes_policy_id'],
            'proposed_by' => $r['proposed_by'] ?? ($seeded ? 'seeded' : null),
            'reason' => $r['reason'] ?? ($seeded ? 'Seeded before Policy installation existed.' : null),
            'proposed_at' => $ts($r['proposed_at'] ?? $r['created_at']),
            'activated_at' => $ts($r['activated_at']),
            'closed_at' => $ts($r['closed_at']),
        ];
    }
}
