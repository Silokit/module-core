<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;

/**
 * SiloWork::runIdempotent on a real Silo database (D55; rule idempotency.atomic-completion; framework-integration
 * §7 point 9): one effect per key, replays without running the work, conflicts on a changed request, no record
 * after a failure, and a concurrent duplicate that waits for the first and replays it, or runs when it rolled back.
 */
final class IdempotentWorkPgTest extends PgTestCase
{
    private const OP = 'app:shop:confirmOrder';
    private const SILO = 'SILO-IDEM-A';

    private int $calls = 0;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$admin->exec("CREATE TABLE idem_effects (silo_id text NOT NULL DEFAULT silokit_current_silo(), n bigserial PRIMARY KEY);
            SELECT silokit_protect_table('idem_effects');");
        self::$admin->exec('GRANT SELECT, INSERT ON idem_effects TO ' . self::$appRole);
        self::$admin->exec('GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ' . self::$appRole);
    }

    private static function work(): PgSiloWork
    {
        return new PgSiloWork(self::tx(), new FixedClock());
    }

    private static function as(Id $principal): SiloContext
    {
        $c = Contexts::service($principal, self::SILO);

        return new SiloContext($c->siloId, $c->principal, $c->requestId, $c->correlationId, $c->security, $c->roles, 'silo_main', $c->membershipVerifiedAt);
    }

    private static function rows(string $sql): int
    {
        return (int) self::$admin->query($sql)->fetchColumn();
    }

    private static function effects(): int
    {
        return self::rows('SELECT count(*) FROM idem_effects');
    }

    /** @return array<mixed> */
    private function confirm(SiloContext $context, string $key, array $request, ?callable $then = null): array
    {
        return self::work()->runIdempotent($context, self::OP, IdempotencyKey::of($key), $request, function (WorkTransaction $tx) use ($then): array {
            ++$this->calls;
            $tx->connection()->exec('INSERT INTO idem_effects DEFAULT VALUES');
            $then && $then();

            return ['order_id' => 'o1', 'status' => 'CONFIRMED', 'meta' => new \stdClass(), 'lines' => [['qty' => 2]]];
        });
    }

    /** @return resource a worker running the same unit of work, blocked until this process's transaction ends */
    private static function duplicate(Id $principal, string $key, array $request, &$pipes)
    {
        $dsn = self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$siloDb);
        $proc = proc_open([PHP_BINARY, __DIR__ . '/idempotent-worker.php', $dsn, self::$appRole, self::$appPassword, self::SILO,
            $principal->value, self::OP, $key, json_encode($request, JSON_THROW_ON_ERROR)], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        usleep(700_000); // long enough for the worker to reach the record's key and wait on it

        return $proc;
    }

    /** @return array<mixed> */
    private static function finished($proc, array $pipes): array
    {
        $out = trim((string) stream_get_contents($pipes[1])) . trim((string) stream_get_contents($pipes[2]));
        proc_close($proc);

        return json_decode($out, true) ?? self::fail("worker said: {$out}");
    }

    public function testTheSameKeyHasOneEffectAndReplaysTheSameResult(): void
    {
        $me = self::as(Id::generate(IdType::ServicePrincipal));
        $before = self::effects();
        $first = $this->confirm($me, 'REQ-0000000000000001', ['order' => 'o1']);
        $again = $this->confirm($me, 'REQ-0000000000000001', ['order' => 'o1']);

        self::assertSame(1, $this->calls, 'the work ran once');
        self::assertSame($before + 1, self::effects());
        self::assertEquals($first, $again);
        self::assertInstanceOf(\stdClass::class, $first['meta'], 'an empty object stays one, on the first call too');
        self::assertInstanceOf(\stdClass::class, $again['meta']);
        self::assertSame(array_keys($first), array_keys($again), 'in the same order');
        self::assertSame(['o1', 'CONFIRMED'], [$again['order_id'], $again['status']]);
        self::assertSame('{"meta": {}, "lines": [{"qty": 2}], "status": "CONFIRMED", "order_id": "o1"}',
            self::$admin->query("SELECT result::text FROM silokit_idempotency_records WHERE operation = '" . self::OP . "' AND principal_id = '{$me->principal->id()->value}'")->fetchColumn());
        self::assertSame(1, self::rows("SELECT count(*) FROM silokit_idempotency_records WHERE principal_id = '{$me->principal->id()->value}'
            AND status = 'completed' AND retain_until >= completed_at + interval '90 days' AND scope_key = 'silo:" . self::SILO . "'"), 'idempotency.retention');

        $other = self::as(Id::generate(IdType::ServicePrincipal));
        $this->confirm($other, 'REQ-0000000000000001', ['order' => 'o1']);
        self::assertSame(2, $this->calls, "another principal's key is its own");
    }

    public function testAChangedRequestUnderTheKeyIsAConflict(): void
    {
        $me = self::as(Id::generate(IdType::ServicePrincipal));
        $this->confirm($me, 'REQ-0000000000000002', ['order' => 'o1']);
        $before = self::effects();
        try {
            $this->confirm($me, 'REQ-0000000000000002', ['order' => 'o2']);
            self::fail('a changed request replayed');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::IdempotencyConflict, $e->errorCode);
        }
        self::assertSame([1, $before], [$this->calls, self::effects()]);
    }

    public function testAFailedAttemptLeavesNoRecordAndTheKeyRunsAgain(): void
    {
        $me = self::as(Id::generate(IdType::ServicePrincipal));
        $before = self::effects();
        try {
            $this->confirm($me, 'REQ-0000000000000003', ['order' => 'o1'], fn () => throw new \DomainException('INVALID_TRANSITION'));
            self::fail('no failure');
        } catch (\DomainException) {
        }
        self::assertSame(0, self::rows("SELECT count(*) FROM silokit_idempotency_records WHERE principal_id = '{$me->principal->id()->value}'"));
        self::assertSame($before, self::effects(), 'the effect rolled back with the claim');

        self::assertSame('CONFIRMED', $this->confirm($me, 'REQ-0000000000000003', ['order' => 'o1'])['status']);
        self::assertSame([2, $before + 1], [$this->calls, self::effects()]);
    }

    public function testAConcurrentDuplicateWaitsForTheFirstAndReplaysIt(): void
    {
        $principal = Id::generate(IdType::ServicePrincipal);
        $before = self::effects();
        $proc = null;
        $pipes = [];
        $first = $this->confirm(self::as($principal), 'REQ-0000000000000004', ['order' => 'o1'], function () use ($principal, &$proc, &$pipes): void {
            $proc = self::duplicate($principal, 'REQ-0000000000000004', ['order' => 'o1'], $pipes);
        });
        $second = self::finished($proc, $pipes);

        self::assertFalse($second['ran'], 'the duplicate did not run the work');
        self::assertEquals(['meta' => [], 'lines' => [['qty' => 2]], 'status' => 'CONFIRMED', 'order_id' => 'o1'], $second['result']);
        self::assertSame('o1', $first['order_id']);
        self::assertSame($before + 1, self::effects(), 'one effect');
    }

    public function testAConcurrentDuplicateRunsWhenTheFirstRollsBack(): void
    {
        $principal = Id::generate(IdType::ServicePrincipal);
        $before = self::effects();
        $proc = null;
        $pipes = [];
        try {
            $this->confirm(self::as($principal), 'REQ-0000000000000005', ['order' => 'o1'], function () use ($principal, &$proc, &$pipes): void {
                $proc = self::duplicate($principal, 'REQ-0000000000000005', ['order' => 'o1'], $pipes);
                throw new \DomainException('refused');
            });
            self::fail('no failure');
        } catch (\DomainException) {
        }
        $second = self::finished($proc, $pipes);

        self::assertTrue($second['ran'], 'the claim was free again');
        self::assertSame(['by' => 'worker'], $second['result']);
        self::assertSame($before + 1, self::effects(), "only the worker's effect");
    }
}
