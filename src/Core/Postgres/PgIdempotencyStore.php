<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Idempotency\IdempotencyOutcome;
use SiloKit\Contracts\Idempotency\IdempotencyRule;
use SiloKit\Contracts\Idempotency\IdempotencyStatus;
use SiloKit\Contracts\Idempotency\IdempotencyStore;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Contracts\Context\SiloContext;

/**
 * `silokit_idempotency_records` (contracts idempotency/record). Keys are stored only as SHA-256.
 * claim() is atomic through INSERT ... ON CONFLICT DO NOTHING on the primary key, committed in its
 * own short transaction so a concurrent duplicate sees in_progress at once. Each call runs in its
 * own SiloTransaction, so row-level security applies.
 *
 * Known limit: the business effect and complete() commit separately. A crash between them leaves
 * the key in_progress → IDEMPOTENCY_IN_PROGRESS → reconciliation. Safe (never twice), not automatic.
 * UNTESTED against PostgreSQL until the integration suite runs.
 */
final class PgIdempotencyStore implements IdempotencyStore
{
    public function __construct(private readonly SiloTransaction $tx, private readonly SiloContext $context)
    {
    }

    public function claim(Scope $scope, string $principalId, string $operation, string $key, string $requestHash): array
    {
        return $this->tx->run($this->context, function (\PDO $pdo) use ($scope, $principalId, $operation, $key, $requestHash): array {
            $ins = $pdo->prepare(
                "INSERT INTO silokit_idempotency_records (silo_id, scope_key, principal_id, operation, key_hash, request_hash, status)
                 VALUES (:silo, :scope, :principal, :operation, :key_hash, :request_hash, 'in_progress')
                 ON CONFLICT DO NOTHING",
            );
            $ins->execute($this->ids($scope, $principalId, $operation, $key) + ['request_hash' => $requestHash, 'silo' => $this->silo($scope)]);
            if ($ins->rowCount() === 1) {
                return ['outcome' => IdempotencyOutcome::Execute, 'result' => null];
            }

            $q = $pdo->prepare('SELECT status, request_hash, result::text AS result FROM silokit_idempotency_records
                WHERE scope_key = :scope AND principal_id = :principal AND operation = :operation AND key_hash = :key_hash');
            $q->execute($this->ids($scope, $principalId, $operation, $key));
            $row = $q->fetch();
            $outcome = IdempotencyRule::decide(IdempotencyStatus::from($row['status']), $row['request_hash'], $requestHash);

            return ['outcome' => $outcome, 'result' => $row['result'] === null ? null : json_decode($row['result'], true, flags: JSON_THROW_ON_ERROR)];
        });
    }

    public function complete(Scope $scope, string $principalId, string $operation, string $key, mixed $result): void
    {
        $this->finish($scope, $principalId, $operation, $key, IdempotencyStatus::Completed, $result);
    }

    public function failFinal(Scope $scope, string $principalId, string $operation, string $key, mixed $result): void
    {
        $this->finish($scope, $principalId, $operation, $key, IdempotencyStatus::FailedFinal, $result);
    }

    public function markNeedsReconciliation(Scope $scope, string $principalId, string $operation, string $key): void
    {
        $this->tx->run($this->context, function (\PDO $pdo) use ($scope, $principalId, $operation, $key): void {
            $pdo->prepare("UPDATE silokit_idempotency_records SET status = 'needs_reconciliation'
                WHERE scope_key = :scope AND principal_id = :principal AND operation = :operation AND key_hash = :key_hash
                  AND status = 'in_progress'")->execute($this->ids($scope, $principalId, $operation, $key));
        });
    }

    private function finish(Scope $scope, string $principalId, string $operation, string $key, IdempotencyStatus $status, mixed $result): void
    {
        $this->tx->run($this->context, function (\PDO $pdo) use ($scope, $principalId, $operation, $key, $status, $result): void {
            $u = $pdo->prepare("UPDATE silokit_idempotency_records
                SET status = :status, result = :result::jsonb, completed_at = now(), retain_until = now() + interval '90 days'
                WHERE scope_key = :scope AND principal_id = :principal AND operation = :operation AND key_hash = :key_hash
                  AND status = 'in_progress'");
            $u->execute($this->ids($scope, $principalId, $operation, $key) + [
                'status' => $status->value,
                'result' => json_encode($result, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            ]);
            if ($u->rowCount() !== 1) {
                throw new \RuntimeException('Idempotency record was not in progress.');
            }
        });
    }

    /** @return array<string, string> */
    private function ids(Scope $scope, string $principalId, string $operation, string $key): array
    {
        return [
            'scope' => 'silo:' . $this->silo($scope),
            'principal' => $principalId,
            'operation' => $operation,
            'key_hash' => \SiloKit\Contracts\Idempotency\IdempotencyKey::of($key)->hash(),
        ];
    }

    private function silo(Scope $scope): string
    {
        if ($scope->isHub() || !$scope->siloId->equals($this->context->siloId)) {
            throw new \LogicException('This store serves only its own Silo; Hub-scoped keys live in the Hub database.');
        }

        return $scope->siloId->value;
    }
}
