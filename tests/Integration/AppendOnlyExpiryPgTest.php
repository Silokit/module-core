<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Postgres\PgAppendOnlyExpiry;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Tests\Doubles\FixedClock;

/**
 * Append-only tables whose old rows expire (D70, rule application.append-only). Only Core's AppendOnlyExpiry deletes
 * them, and only rows older than the table's period. UPDATE and TRUNCATE stay refused, and so do a direct DELETE and
 * a table that isn't marked. A Silo legal hold stops expiry, and the period is never shortened.
 */
final class AppendOnlyExpiryPgTest extends PgTestCase
{
    private const SILO = 'SILO-LOG-A';
    private static \PDO $hub;
    private static string $dir;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$dir = sys_get_temp_dir() . '/silokit-expiry-' . bin2hex(random_bytes(4));
        $files = [
            'ok/0001_log.sql' => "CREATE TABLE shop_log (\n    silo_id text NOT NULL DEFAULT silokit_current_silo(),\n    log_id bigserial PRIMARY KEY,\n    at timestamptz NOT NULL DEFAULT now(),\n    ip text\n);\n"
                . "SELECT silokit_protect_table('shop_log');\nSELECT silokit_append_only('shop_log');\nSELECT silokit_append_only_expires('shop_log', 'at', interval '90 days');\n"
                . "CREATE TABLE shop_events (\n    silo_id text NOT NULL DEFAULT silokit_current_silo(),\n    event_id bigserial PRIMARY KEY,\n    at timestamptz NOT NULL DEFAULT now()\n);\n"
                . "SELECT silokit_protect_table('shop_events');\nSELECT silokit_append_only('shop_events');\n",
            'shorter/0002_shorter.sql' => "SELECT silokit_append_only_expires('shop_log', 'at', interval '30 days');\n",
            'too-short/0002_short.sql' => "SELECT silokit_append_only_expires('shop_events', 'at', interval '6 days');\n",
            'core-table/0002_core.sql' => "SELECT silokit_append_only_expires('silokit_audit_records', 'recorded_at', interval '90 days');\n",
            'longer/0002_longer.sql' => "SELECT silokit_append_only_expires('shop_log', 'at', interval '120 days');\n",
        ];
        foreach (['shorter', 'too-short', 'core-table', 'longer'] as $d) {
            $files["{$d}/0001_log.sql"] = $files['ok/0001_log.sql'];
        }
        foreach ($files as $path => $sql) {
            @mkdir(\dirname(self::$dir . '/' . $path), 0700, true);
            file_put_contents(self::$dir . '/' . $path, $sql);
        }
        (new Migrator())->migrate(self::$admin, self::$dir . '/ok', 'app:shop');
        self::$admin->exec('GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON shop_log, shop_events TO ' . self::$appRole);
        self::$admin->exec('GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ' . self::$appRole);
        $doc = ['policy_id' => Id::generate(IdType::Policy)->value, 'version' => '1.0.0', 'silo_id' => self::SILO, 'rules' => [
            ['rule_id' => 'expire-log', 'effect' => 'ALLOW', 'roles' => ['operator'], 'actions' => ['EXPIRE'], 'resource_types' => ['shop_log', 'shop_events']],
        ]];
        self::$admin->prepare("INSERT INTO silokit_policy_documents (silo_id, policy_id, version, document, active) VALUES (?, ?, '1.0.0', ?::jsonb, true)")
            ->execute([self::SILO, $doc['policy_id'], json_encode($doc)]);
        self::$hub = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        self::$hub->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES ('" . self::SILO . "', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'pl-main')");
        // 3 rows past 90 days, 1 inside; another Silo's old row stays out of reach.
        self::$admin->exec("INSERT INTO shop_log (silo_id, at, ip) VALUES ('" . self::SILO . "', now() - interval '200 days', '10.0.0.1'),
            ('" . self::SILO . "', now() - interval '120 days', '10.0.0.2'), ('" . self::SILO . "', now() - interval '91 days', '10.0.0.3'),
            ('" . self::SILO . "', now() - interval '89 days', '10.0.0.4'), ('SILO-LOG-B', now() - interval '300 days', '10.0.0.5')");
        self::$admin->exec("INSERT INTO shop_events (silo_id, at) VALUES ('" . self::SILO . "', now() - interval '400 days')");
    }

    private static function expiry(): PgAppendOnlyExpiry
    {
        $work = new PgSiloWork(self::tx(), new FixedClock());

        return new PgAppendOnlyExpiry($work, $work, static fn (): \PDO => self::$hub);
    }

    private static function number(string $sql): int
    {
        return (int) self::$admin->query($sql)->fetchColumn();
    }

    private static function refused(string $dir, string $expect): void
    {
        try {
            (new Migrator())->migrate(self::$admin, self::$dir . '/' . $dir, 'app:shop');
            self::fail("{$dir} was accepted");
        } catch (\RuntimeException|\PDOException $e) {
            self::assertStringContainsString($expect, $e->getMessage(), $dir);
        }
    }

    public function testTheMarkKeepsAtLeastSevenDaysAndIsNeverShortened(): void
    {
        self::refused('shorter', 'a shorter period needs a new decision');
        self::refused('too-short', 'at least 7 days');
        self::refused('core-table', 'outside:silokit_audit_records'); // the application rules speak before the function
        self::assertSame('90 days', (string) self::$admin->query("SELECT keep::text FROM silokit_append_only_expiry WHERE table_name = 'shop_log'")->fetchColumn());
    }

    public function testOnlyCoreDeletesAndOnlyExpiredRows(): void
    {
        $context = self::context(self::SILO, ['operator']);
        $work = new PgSiloWork(self::tx(), new FixedClock());
        foreach (["UPDATE shop_log SET ip = 'x'", 'DELETE FROM shop_log', 'TRUNCATE shop_log',
            "SELECT set_config('silokit.expiring', 'shop_log', true); UPDATE shop_log SET ip = 'x'"] as $sql) {
            try {
                $work->run($context, fn (WorkTransaction $tx) => $tx->connection()->exec($sql));
                self::fail("{$sql} was allowed");
            } catch (\PDOException $e) {
                self::assertStringContainsString('append-only', $e->getMessage(), $sql);
            }
        }
        try {
            self::expiry()->expire(self::context(self::SILO, ['buyer']), 'shop_log');
            self::fail('expired without Policy');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::PolicyDenied, $e->errorCode);
        }

        self::$hub->exec("INSERT INTO silokit_legal_holds (silo_id, hold_ref) VALUES ('" . self::SILO . "', 'case-1')");
        try {
            self::expiry()->expire($context, 'shop_log');
            self::fail('expired under a legal hold');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::InvalidTransition, $e->errorCode);
            self::assertStringContainsString('no_legal_holds', $e->getMessage());
        }
        self::$hub->exec("UPDATE silokit_legal_holds SET released_at = now() WHERE hold_ref = 'case-1'");

        self::assertSame(2, self::expiry()->expire($context, 'shop_log', 2), 'the oldest first, at most the limit');
        self::assertSame(1, self::expiry()->expire($context, 'shop_log'));
        self::assertSame(0, self::expiry()->expire($context, 'shop_log'), 'safe to repeat');
        self::assertSame(['10.0.0.4', '10.0.0.5'], self::$admin->query('SELECT ip FROM shop_log ORDER BY ip')->fetchAll(\PDO::FETCH_COLUMN),
            'the young row and the other Silo\'s stay');
        self::assertSame(3, self::number("SELECT coalesce(sum((record -> 'after' ->> 'deleted')::int), 0) FROM silokit_audit_records
            WHERE silo_id = '" . self::SILO . "' AND record ->> 'action' = 'EXPIRE' AND record -> 'resource' ->> 'type' = 'shop_log'"), 'every expiry is audited');

        try {
            self::expiry()->expire($context, 'shop_events');
            self::fail('a table not marked expired');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::ResourceNotFound, $e->errorCode);
        }
        self::assertSame(1, self::number('SELECT count(*) FROM shop_events'));
    }
}
