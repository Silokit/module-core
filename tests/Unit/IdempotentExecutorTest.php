<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Idempotency\IdempotentExecutor;
use SiloKit\Core\Idempotency\NoEffect;
use SiloKit\Core\Tests\Doubles\InMemoryIdempotencyStore;

final class IdempotentExecutorTest extends TestCase
{
    private InMemoryIdempotencyStore $store;
    private IdempotentExecutor $executor;
    private Scope $scope;
    private int $runs = 0;

    protected function setUp(): void
    {
        $this->store = new InMemoryIdempotencyStore();
        $this->executor = new IdempotentExecutor($this->store);
        $this->scope = Scope::silo(SiloId::of('SILO-MY-FAKA-ZA'));
    }

    private function createOrder(?string $key, array $body, ?callable $work = null): mixed
    {
        return $this->executor->run($this->scope, 'psn_01J00000000000000000000001', 'createOrder', $key, [], $body,
            $work ?? function (): array { ++$this->runs; return ['order_id' => 'ord_' . $this->runs]; });
    }

    private function expectCode(ErrorCode $code, callable $fn): void
    {
        try {
            $fn();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode);
        }
    }

    public function testDuplicateRequestsCreateNoDuplicates(): void
    {
        $first = $this->createOrder('order-key-0000001', ['product' => 'p1', 'quantity' => 1]);
        $again = $this->createOrder('order-key-0000001', ['quantity' => 1, 'product' => 'p1']); // same request, keys reordered
        self::assertSame($first, $again);
        self::assertSame(1, $this->runs);
    }

    public function testKeyReuseWithChangedPayloadConflicts(): void
    {
        $this->createOrder('order-key-0000001', ['product' => 'p1', 'quantity' => 1]);
        $this->expectCode(ErrorCode::IdempotencyConflict, fn () => $this->createOrder('order-key-0000001', ['product' => 'p1', 'quantity' => 2]));
        self::assertSame(1, $this->runs);
    }

    public function testConcurrentDuplicateIsRefusedWhileTheFirstRuns(): void
    {
        $this->createOrder('order-key-0000001', ['a' => 1], function (): string {
            $this->expectCode(ErrorCode::IdempotencyInProgress, fn () => $this->createOrder('order-key-0000001', ['a' => 1]));

            return 'first';
        });
        self::assertSame('first', $this->createOrder('order-key-0000001', ['a' => 1]));
    }

    public function testInterruptedRequestIsNeverReExecuted(): void
    {
        try {
            $this->createOrder('order-key-0000001', ['a' => 1], function (): never { ++$this->runs; throw new \RuntimeException('provider timeout'); });
            self::fail('Error must propagate.');
        } catch (\RuntimeException $e) {
            self::assertSame('provider timeout', $e->getMessage());
        }
        $this->expectCode(ErrorCode::IdempotencyInProgress, fn () => $this->createOrder('order-key-0000001', ['a' => 1]));
        self::assertSame(1, $this->runs, 'outcome unknown: needs reconciliation, never a second attempt');
    }

    public function testProvenNoEffectFailureReplaysAsTheSameFailure(): void
    {
        $fail = function (): never {
            ++$this->runs;
            throw NoEffect::because(new SiloKitException(ErrorCode::InsufficientFunds));
        };
        $this->expectCode(ErrorCode::InsufficientFunds, fn () => $this->createOrder('order-key-0000001', ['a' => 1], $fail));
        $this->expectCode(ErrorCode::InsufficientFunds, fn () => $this->createOrder('order-key-0000001', ['a' => 1]));
        self::assertSame(1, $this->runs);
    }

    public function testKeysAreScopedAndRequired(): void
    {
        $this->createOrder('order-key-0000001', ['a' => 1]);
        $other = $this->executor->run(Scope::silo(SiloId::of('SILO-OTHER-ZA')), 'psn_01J00000000000000000000001', 'createOrder', 'order-key-0000001', [], ['a' => 1], fn () => 'other silo');
        self::assertSame('other silo', $other);
        foreach ([null, ''] as $missing) {
            $this->expectCode(ErrorCode::IdempotencyKeyRequired, fn () => $this->createOrder($missing, ['a' => 1]));
        }
        foreach (['short', str_repeat('k', 129), 'has spaces in the key', "order-key-0000001\n", 'order-key-00000/1'] as $bad) {
            $this->expectCode(ErrorCode::ValidationFailed, fn () => $this->createOrder($bad, ['a' => 1]));
        }
    }
}
