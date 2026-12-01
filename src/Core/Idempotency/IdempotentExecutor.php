<?php

declare(strict_types=1);

namespace SiloKit\Core\Idempotency;

use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Idempotency\IdempotencyOutcome;
use SiloKit\Contracts\Idempotency\IdempotencyStore;
use SiloKit\Contracts\Idempotency\RequestFingerprint;
use SiloKit\Contracts\Idempotency\Scope;

/**
 * Runs a mutation at most once per (scope, principal, operation, key):
 * claim → run → complete. Same key and same request → the stored result. Same key and a different
 * request → IDEMPOTENCY_CONFLICT. Still running or interrupted → IDEMPOTENCY_IN_PROGRESS, and an
 * interrupted request is never re-run (contracts idempotency-record lifecycle).
 */
final class IdempotentExecutor
{
    public function __construct(private readonly IdempotencyStore $store)
    {
    }

    /**
     * @template T
     * @param array<string, mixed>|\stdClass $pathParams
     * @param callable(): T $work
     * @return T|mixed the operation's result, or the stored result of the first execution
     * @throws SiloKitException IDEMPOTENCY_KEY_REQUIRED, IDEMPOTENCY_CONFLICT, IDEMPOTENCY_IN_PROGRESS
     */
    public function run(Scope $scope, string $principalId, string $operation, ?string $key, array|\stdClass $pathParams, mixed $body, callable $work): mixed
    {
        if ($key === null || trim($key) === '' || \strlen($key) > 255) {
            throw new SiloKitException(ErrorCode::IdempotencyKeyRequired, 'Mutations need an Idempotency-Key (1–255 characters).');
        }
        $hash = RequestFingerprint::of($operation, $pathParams, $body);

        $claim = $this->store->claim($scope, $principalId, $operation, $key, $hash);
        if ($claim['outcome'] === IdempotencyOutcome::ReturnStoredResult) {
            return self::replay($claim['result']);
        }

        try {
            $result = $work();
        } catch (NoEffect $e) {
            $cause = $e->getPrevious() ?? $e;
            $code = $cause instanceof SiloKitException ? $cause->errorCode : ErrorCode::InternalError;
            $this->store->failFinal($scope, $principalId, $operation, $key, ['ok' => false, 'error_code' => $code->value]);

            throw $cause;
        } catch (\Throwable $e) {
            $this->store->markNeedsReconciliation($scope, $principalId, $operation, $key);

            throw $e;
        }

        $this->store->complete($scope, $principalId, $operation, $key, ['ok' => true, 'value' => $result]);

        return $result;
    }

    /** A stored success returns its value; a stored final failure fails the same way again. */
    private static function replay(mixed $stored): mixed
    {
        if (!\is_array($stored) || !\array_key_exists('ok', $stored)) {
            throw new SiloKitException(ErrorCode::InternalError, 'Stored idempotent result is malformed.');
        }
        if ($stored['ok'] === true) {
            return $stored['value'] ?? null;
        }

        throw new SiloKitException(ErrorCode::tryFrom((string) ($stored['error_code'] ?? '')) ?? ErrorCode::InternalError, 'Replayed final failure.');
    }
}
