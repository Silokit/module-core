<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Idempotency\IdempotencyOutcome;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Idempotency\IdempotentExecutor;
use SiloKit\Core\Postgres\PgIdempotencyStore;

/** Spec 14.4: duplicate requests create no duplicates; key reuse with a changed payload conflicts;
 *  concurrent duplicates produce one effect. */
final class IdempotencyStoreTest extends PgTestCase
{
    public function testClaimIsAtomicAcrossConnections(): void
    {
        $context = self::context('SILO-IDEM');
        $scope = Scope::silo($context->siloId);
        // Two independent connection pools, as two app servers would have.
        $first = new PgIdempotencyStore(self::tx(), $context);
        $second = new PgIdempotencyStore(self::tx(), $context);
        $hash = 'sha256:' . str_repeat('a', 64);

        self::assertSame(IdempotencyOutcome::Execute, $first->claim($scope, 'psn_x', 'createOrder', 'order-key-0000001', $hash)['outcome']);
        try {
            $second->claim($scope, 'psn_x', 'createOrder', 'order-key-0000001', $hash);
            self::fail('Concurrent duplicate must not execute.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::IdempotencyInProgress, $e->errorCode);
        }

        $first->complete($scope, 'psn_x', 'createOrder', 'order-key-0000001', ['ok' => true, 'value' => ['order_id' => 'ord_1']]);
        self::assertSame(['ok' => true, 'value' => ['order_id' => 'ord_1']], $second->claim($scope, 'psn_x', 'createOrder', 'order-key-0000001', $hash)['result']);

        try {
            $second->claim($scope, 'psn_x', 'createOrder', 'order-key-0000001', 'sha256:' . str_repeat('b', 64));
            self::fail('Changed payload must conflict.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::IdempotencyConflict, $e->errorCode);
        }

        $row = self::$admin->query("SELECT key_hash, retain_until - completed_at >= interval '90 days' AS retained FROM silokit_idempotency_records WHERE silo_id = 'SILO-IDEM'")->fetch();
        self::assertSame('sha256:' . hash('sha256', 'order-key-0000001'), $row['key_hash'], 'raw keys are never stored');
        self::assertTrue((bool) $row['retained']);
    }

    public function testExecutorRunsOnceAndInterruptedRunsNeedReconciliation(): void
    {
        $context = self::context('SILO-EXEC');
        $executor = new IdempotentExecutor(new PgIdempotencyStore(self::tx(), $context));
        $scope = Scope::silo($context->siloId);
        $runs = 0;
        $work = function () use (&$runs): array { ++$runs; return ['n' => $runs]; };

        self::assertSame(['n' => 1], $executor->run($scope, 'psn_x', 'createOrder', 'order-key-0000001', [], ['a' => 1], $work));
        self::assertSame(['n' => 1], $executor->run($scope, 'psn_x', 'createOrder', 'order-key-0000001', [], ['a' => 1], $work));
        self::assertSame(1, $runs);

        try {
            $executor->run($scope, 'psn_x', 'pay', 'order-key-0000002', [], ['a' => 1], function (): never { throw new \RuntimeException('timeout'); });
        } catch (\RuntimeException) {
        }
        try {
            $executor->run($scope, 'psn_x', 'pay', 'order-key-0000002', [], ['a' => 1], $work);
            self::fail('An interrupted request was re-run.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::IdempotencyInProgress, $e->errorCode);
        }
        self::assertSame(1, $runs);
    }
}
