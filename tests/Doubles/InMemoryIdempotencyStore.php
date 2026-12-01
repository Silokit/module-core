<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Idempotency\IdempotencyOutcome;
use SiloKit\Contracts\Idempotency\IdempotencyRule;
use SiloKit\Contracts\Idempotency\IdempotencyStatus;
use SiloKit\Contracts\Idempotency\IdempotencyStore;
use SiloKit\Contracts\Idempotency\Scope;

/** Test double: single-threaded, so claim() is trivially atomic. Real atomicity needs PostgreSQL tests. */
final class InMemoryIdempotencyStore implements IdempotencyStore
{
    /** @var array<string, array{status: IdempotencyStatus, hash: string, result: mixed}> */
    public array $records = [];

    public function claim(Scope $scope, string $principalId, string $operation, string $key, string $requestHash): array
    {
        $id = self::id($scope, $principalId, $operation, $key);
        $existing = $this->records[$id] ?? null;
        $outcome = IdempotencyRule::decide($existing['status'] ?? null, $existing['hash'] ?? null, $requestHash);
        if ($outcome === IdempotencyOutcome::Execute) {
            $this->records[$id] = ['status' => IdempotencyStatus::InProgress, 'hash' => $requestHash, 'result' => null];
        }

        return ['outcome' => $outcome, 'result' => $existing['result'] ?? null];
    }

    public function complete(Scope $scope, string $principalId, string $operation, string $key, mixed $result): void
    {
        $this->move($scope, $principalId, $operation, $key, IdempotencyStatus::Completed, $result);
    }

    public function failFinal(Scope $scope, string $principalId, string $operation, string $key, mixed $result): void
    {
        $this->move($scope, $principalId, $operation, $key, IdempotencyStatus::FailedFinal, $result);
    }

    public function markNeedsReconciliation(Scope $scope, string $principalId, string $operation, string $key): void
    {
        $this->move($scope, $principalId, $operation, $key, IdempotencyStatus::NeedsReconciliation, null);
    }

    private function move(Scope $scope, string $principalId, string $operation, string $key, IdempotencyStatus $to, mixed $result): void
    {
        $id = self::id($scope, $principalId, $operation, $key);
        $this->records[$id]['status'] = $to;
        $this->records[$id]['result'] = $result;
    }

    private static function id(Scope $scope, string $principalId, string $operation, string $key): string
    {
        return json_encode([$scope->toContract(), $principalId, $operation, $key], JSON_THROW_ON_ERROR);
    }
}
