<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Tests\Doubles\FixedClock;

/**
 * An application's own tables (D53; rules application.*; framework-integration §8 conformance points 6–8) on a
 * real Silo database: its migrations, the prefix and isolation rules, append-only tables, and its rows committing
 * with audit and outbox in Core's unit of work, kept to their Silo.
 */
final class ApplicationTablesPgTest extends PgTestCase
{
    private static string $dir;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$dir = sys_get_temp_dir() . '/silokit-app-' . bin2hex(random_bytes(4));
        $files = [
            'ok/0001_orders.sql' => "CREATE TABLE shop_orders (\n    silo_id text NOT NULL DEFAULT silokit_current_silo(),\n    order_id text PRIMARY KEY,\n    status text NOT NULL\n);\n"
                . "SELECT silokit_protect_table('shop_orders');\n"
                . "CREATE TABLE shop_order_events (\n    silo_id text NOT NULL DEFAULT silokit_current_silo(),\n    event_id bigserial PRIMARY KEY,\n    order_id text NOT NULL REFERENCES shop_orders (order_id),\n    event text NOT NULL\n);\n"
                . "SELECT silokit_protect_table('shop_order_events');\nSELECT silokit_append_only('shop_order_events');\n",
            'no-silo-id/0002_people.sql' => "CREATE TABLE shop_people (person_id text PRIMARY KEY);\n",
            'unprotected/0002_x.sql' => "CREATE TABLE shop_x (silo_id text NOT NULL DEFAULT silokit_current_silo());\n",
            'outside/0002_x.sql' => "ALTER TABLE silokit_outbox_messages ADD COLUMN shop_flag int;\n",
            'unprefixed/0002_x.sql' => "CREATE TABLE orders (silo_id text NOT NULL);\nSELECT silokit_protect_table('orders');\n",
        ];
        foreach (['no-silo-id', 'unprotected', 'outside', 'unprefixed'] as $bad) { // each adds a 0002 after the applied 0001
            $files["{$bad}/0001_orders.sql"] = $files['ok/0001_orders.sql'];
        }
        foreach ($files as $path => $sql) {
            @mkdir(\dirname(self::$dir . '/' . $path), 0700, true);
            file_put_contents(self::$dir . '/' . $path, $sql);
        }
        self::assertSame(['app:shop/0001_orders'], (new Migrator())->migrate(self::$admin, self::$dir . '/ok', 'app:shop'));
        self::$admin->exec('GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON shop_orders, shop_order_events TO ' . self::$appRole);
        self::$admin->exec('GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ' . self::$appRole);
    }

    private static function work(): PgSiloWork
    {
        return new PgSiloWork(self::tx(), new FixedClock());
    }

    private static function rows(string $sql): int
    {
        return (int) self::$admin->query($sql)->fetchColumn();
    }

    private static function event(string $silo): EventEnvelope
    {
        $c = self::context($silo);

        return new EventEnvelope(Id::generate(IdType::Event), 'OrderHandedOver', 1, Scope::silo(SiloId::of($silo)), 'shop_order', 'o1', 1,
            (new FixedClock())->now(), 'app:shop', $c->correlationId, null, $c->requestId, ['order_id' => 'o1']);
    }

    private static function refused(string $dir, string $expect): void
    {
        try {
            (new Migrator())->migrate(self::$admin, self::$dir . '/' . $dir, 'app:shop');
            self::fail("{$dir} was accepted");
        } catch (\RuntimeException $e) {
            self::assertStringContainsString($expect, $e->getMessage(), $dir);
        }
    }

    public function testApplicationMigrationsKeepToTheirPrefixAndToSiloIsolation(): void
    {
        self::assertSame([], (new Migrator())->migrate(self::$admin, self::$dir . '/ok', 'app:shop'), 'already applied');
        self::refused('no-silo-id', 'silo_id:shop_people');
        self::refused('unprotected', 'shop_x'); // Core's own isolation check speaks first
        self::refused('outside', 'outside:silokit_outbox_messages');
        self::refused('unprefixed', 'prefix:orders');
        self::assertSame(0, self::rows("SELECT count(*) FROM pg_class WHERE relname IN ('shop_people', 'shop_x', 'orders')"), 'all rolled back');
        self::assertSame(0, self::rows("SELECT count(*) FROM information_schema.columns WHERE column_name = 'shop_flag'"));
        self::assertSame(1, self::rows("SELECT count(*) FROM silokit_migrations WHERE id LIKE 'app:shop/%'"));
    }

    public function testApplicationMigrationsNeverRunOnTheHub(): void
    {
        $hub = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        $this->expectExceptionMessage('Silo databases only');
        (new Migrator())->migrate($hub, self::$dir . '/ok', 'app:shop');
    }

    public function testRowsCommitWithTheirAuditAndEventsAndStayInTheirSilo(): void
    {
        $context = self::context('SILO-SHOP-A');
        $audit = self::work()->run($context, function (WorkTransaction $tx) use ($context): string {
            $tx->connection()->prepare("INSERT INTO shop_orders (order_id, status) VALUES ('o1', 'open')")->execute();
            $tx->connection()->prepare("INSERT INTO shop_order_events (order_id, event) VALUES ('o1', 'created')")->execute();
            $tx->outbox()->add(self::event('SILO-SHOP-A'));

            return $tx->audit()->record($context, 'CREATE', 'shop_order', 'o1', AuditResult::Success);
        });
        self::assertSame([1, 1, 1, 1], [self::rows("SELECT count(*) FROM shop_orders WHERE silo_id = 'SILO-SHOP-A'"),
            self::rows("SELECT count(*) FROM shop_order_events WHERE silo_id = 'SILO-SHOP-A'"),
            self::rows("SELECT count(*) FROM silokit_outbox_messages WHERE silo_id = 'SILO-SHOP-A'"),
            self::rows("SELECT count(*) FROM silokit_audit_records WHERE audit_id = '{$audit}'")], 'point 6: together');

        try {
            self::work()->run($context, function (WorkTransaction $tx) use ($context): void {
                $tx->connection()->prepare("INSERT INTO shop_orders (order_id, status) VALUES ('o2', 'open')")->execute();
                $tx->outbox()->add(self::event('SILO-SHOP-A'));
                $tx->audit()->record($context, 'CREATE', 'shop_order', 'o2', AuditResult::Success);
                throw new \DomainException('the business rule says no');
            });
            self::fail('no rollback');
        } catch (\DomainException) {
        }
        self::assertSame([0, 1], [self::rows("SELECT count(*) FROM shop_orders WHERE order_id = 'o2'"),
            self::rows("SELECT count(*) FROM silokit_outbox_messages WHERE silo_id = 'SILO-SHOP-A'")], 'point 6: rolled back together');

        $other = self::context('SILO-SHOP-B');
        self::assertSame(0, (int) self::work()->run($other, fn (WorkTransaction $tx) => $tx->connection()->query('SELECT count(*) FROM shop_orders')->fetchColumn()),
            'point 7: another Silo sees nothing');
        try {
            self::work()->run($other, fn (WorkTransaction $tx) => $tx->connection()->exec("INSERT INTO shop_orders (silo_id, order_id, status) VALUES ('SILO-SHOP-A', 'o3', 'open')"));
            self::fail('wrote into another Silo');
        } catch (\PDOException $e) {
            self::assertStringContainsString('row-level security', $e->getMessage());
        }
        self::assertSame(0, (int) self::work()->run($other, fn (WorkTransaction $tx) => $tx->connection()->exec("UPDATE shop_orders SET status = 'x'")),
            'point 7: nothing to update across Silos');
    }

    public function testAppendOnlyTablesRefuseChangesWhateverTheGrants(): void
    {
        $context = self::context('SILO-SHOP-C');
        self::work()->run($context, function (WorkTransaction $tx): void {
            $tx->connection()->exec("INSERT INTO shop_orders (order_id, status) VALUES ('c1', 'open')");
            $tx->connection()->exec("INSERT INTO shop_order_events (order_id, event) VALUES ('c1', 'created')");
        });
        foreach (["UPDATE shop_order_events SET event = 'forged'", 'DELETE FROM shop_order_events', 'TRUNCATE shop_order_events'] as $sql) {
            try {
                self::work()->run($context, fn (WorkTransaction $tx) => $tx->connection()->exec($sql));
                self::fail("{$sql} was allowed");
            } catch (\PDOException $e) {
                self::assertStringContainsString('append-only', $e->getMessage(), 'point 8: ' . $sql);
            }
        }
        $this->expectException(\PDOException::class);
        self::$admin->exec("UPDATE shop_order_events SET event = 'forged'"); // not even the owner
    }
}
