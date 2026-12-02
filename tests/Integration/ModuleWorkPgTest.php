<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Modules' tables, migrations and atomic work (spec 3.3.4, 6.3, 6.9) on a real Silo database. */
final class ModuleWorkPgTest extends PgTestCase
{
    private static string $dir;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$dir = sys_get_temp_dir() . '/silokit-mod-' . bin2hex(random_bytes(4));
        mkdir(self::$dir . '/ok', 0700, true);
        mkdir(self::$dir . '/leaky', 0700, true);
        file_put_contents(self::$dir . '/ok/0001_widgets.sql', "CREATE TABLE widgets_items (\n    silo_id text NOT NULL DEFAULT silokit_current_silo(),\n    item_id text PRIMARY KEY\n);\nSELECT silokit_protect_table('widgets_items');\n");
        file_put_contents(self::$dir . '/leaky/0001_widgets.sql', "CREATE TABLE widgets_leak (silo_id text NOT NULL, x text);\n");
        $migrated = (new Migrator())->migrate(self::$admin, self::$dir . '/ok', 'module:widgets');
        self::assertSame(['module:widgets/0001_widgets'], $migrated);
        self::$admin->exec('GRANT SELECT, INSERT ON widgets_items TO ' . self::$appRole);
    }

    private static function work(): PgSiloWork
    {
        return new PgSiloWork(self::tx(), new FixedClock());
    }

    private static function event(string $silo): EventEnvelope
    {
        $c = self::context($silo);

        return new EventEnvelope(Id::generate(IdType::Event), 'WidgetCreated', 1, Scope::silo(SiloId::of($silo)), 'widget', 'w1', 1,
            (new FixedClock())->now(), 'module-widgets', $c->correlationId, null, $c->requestId, ['id' => 'w1']);
    }

    private static function rows(string $sql): int
    {
        return (int) self::$admin->query($sql)->fetchColumn();
    }

    public function testModuleMigrationsAreNamespacedAndMustProtectTheirTables(): void
    {
        self::assertSame([], (new Migrator())->migrate(self::$admin, self::$dir . '/ok', 'module:widgets'), 'already applied');
        self::assertSame([], (new Migrator())->migrate(self::$admin, \dirname(__DIR__, 2) . '/database/migrations/silo'), "Core's own run is unaffected by module rows");
        try {
            (new Migrator())->migrate(self::$admin, self::$dir . '/leaky', 'module:leaky');
            self::fail('A table without Silo isolation was accepted.');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('widgets_leak', $e->getMessage());
        }
        self::assertSame(0, self::rows("SELECT count(*) FROM pg_class WHERE relname = 'widgets_leak'"), 'rolled back');
        self::assertSame(0, self::rows("SELECT count(*) FROM silokit_migrations WHERE id LIKE 'module:leaky/%'"));
    }

    public function testWorkCommitsRowsAuditAndOutboxTogetherAndIsolatedBySilo(): void
    {
        $context = self::context('SILO-WRK');
        $auditId = self::work()->run($context, function (WorkTransaction $tx) use ($context): string {
            $tx->connection()->prepare('INSERT INTO widgets_items (item_id) VALUES (:id)')->execute(['id' => 'w1']);
            $tx->outbox()->add(self::event('SILO-WRK'));

            return $tx->audit()->record($context, 'CREATE', 'widget', 'w1', AuditResult::Success);
        });
        self::assertSame([1, 1, 1], [self::rows("SELECT count(*) FROM widgets_items WHERE silo_id = 'SILO-WRK'"),
            self::rows("SELECT count(*) FROM silokit_outbox_messages WHERE silo_id = 'SILO-WRK'"),
            self::rows("SELECT count(*) FROM silokit_audit_records WHERE audit_id = '{$auditId}'")]);
        self::assertSame(0, (int) self::work()->run(self::context('SILO-OTHER'), fn (WorkTransaction $tx) => $tx->connection()->query('SELECT count(*) FROM widgets_items')->fetchColumn()),
            'another Silo sees nothing');

        try {
            self::work()->run($context, function (WorkTransaction $tx) use ($context): never {
                $tx->connection()->prepare('INSERT INTO widgets_items (item_id) VALUES (:id)')->execute(['id' => 'w2']);
                $tx->outbox()->add(self::event('SILO-WRK'));
                $tx->audit()->record($context, 'CREATE', 'widget', 'w2', AuditResult::Success);
                throw new \DomainException('ledger did not balance');
            });
        } catch (\DomainException) {
        }
        self::assertSame([1, 1, 1], [self::rows("SELECT count(*) FROM widgets_items WHERE silo_id = 'SILO-WRK'"),
            self::rows("SELECT count(*) FROM silokit_outbox_messages WHERE silo_id = 'SILO-WRK'"),
            self::rows("SELECT count(*) FROM silokit_audit_records WHERE silo_id = 'SILO-WRK'")], 'nothing partial committed (6.3)');
    }

    public function testAuditAppendsAreSerializedPerSiloWhileATransactionIsOpen(): void
    {
        $context = self::context('SILO-LCK');
        $probe = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$siloDb));
        $try = static fn (string $silo): bool => $probe->query("SELECT pg_try_advisory_xact_lock(hashtextextended('silokit.audit:{$silo}', 0))")->fetchColumn() === true;

        self::work()->run($context, function (WorkTransaction $tx) use ($context, $try, $probe): void {
            $tx->audit()->record($context, 'CREATE', 'widget', 'w', AuditResult::Success);
            $probe->beginTransaction();
            self::assertFalse($try('SILO-LCK'), "this Silo's stream is held until commit");
            self::assertTrue($try('SILO-ELSE'), 'other Silos are not held');
            $probe->rollBack();
        });
        $probe->beginTransaction();
        self::assertTrue($try('SILO-LCK'), 'released at commit');
        $probe->rollBack();
    }

    public function testSerializationFailuresRetryTheWholeUnitWithinABound(): void
    {
        $failure = static fn (string $state): \PDOException => new class ($state) extends \PDOException {
            public function __construct(string $state)
            {
                parent::__construct("SQLSTATE[{$state}]");
                $this->code = $state;
            }
        };
        $runs = 0;
        $result = self::work()->run(self::context('SILO-RTY'), function (WorkTransaction $tx) use (&$runs, $failure): string {
            $tx->connection()->prepare('INSERT INTO widgets_items (item_id) VALUES (:id)')->execute(['id' => 'r' . ++$runs]);
            if ($runs < 3) {
                throw $failure($runs === 1 ? '40001' : '40P01');
            }

            return 'done';
        });
        self::assertSame(['done', 3, 1], [$result, $runs, self::rows("SELECT count(*) FROM widgets_items WHERE silo_id = 'SILO-RTY'")], 'earlier attempts rolled back');

        foreach ([['40001', 3], ['23505', 1]] as [$state, $expectedRuns]) {
            $runs = 0;
            try {
                self::work()->run(self::context('SILO-RTY'), function () use (&$runs, $failure, $state): never {
                    ++$runs;
                    throw $failure($state);
                });
            } catch (\PDOException $e) {
                self::assertSame([$state, $expectedRuns], [(string) $e->getCode(), $runs], 'bounded; non-retryable errors are not retried');
            }
        }
    }

    /** A standalone audit write that would wait on a transaction its own request holds fails in bounded time instead of hanging. */
    public function testAnAuditWriterBlockedByItsOwnRequestTimesOutInsteadOfHanging(): void
    {
        $context = self::context('SILO-HANG');
        $separate = new \SiloKit\Core\Postgres\PgAuditWriter(self::tx(self::appConnections()), new FixedClock()); // its own session
        $started = microtime(true);
        $code = self::work()->run($context, function (WorkTransaction $tx) use ($context, $separate): ?string {
            $tx->audit()->record($context, 'CREATE', 'widget', 'w', AuditResult::Success); // this transaction now holds the stream
            try {
                $separate->record($context, 'FREEZE', 'freeze', 'f', AuditResult::Success);
            } catch (\SiloKit\Contracts\Error\SiloKitException $e) {
                return $e->errorCode->value;
            }

            return null;
        });
        $waited = microtime(true) - $started;
        self::assertSame('AUDIT_UNAVAILABLE', $code, 'an audit outage, never an unaudited success');
        self::assertLessThan(30, $waited, 'bounded by the lock timeout');
    }
}
