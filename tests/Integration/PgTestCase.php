<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Tests\Contexts;

/**
 * Real PostgreSQL. Needs SILOKIT_TEST_PG_DSN (+ _USER, _PASSWORD) for a role that can create
 * databases and roles. Each test class gets fresh Hub and Silo databases and an application role
 * WITHOUT superuser or BYPASSRLS, because superusers ignore row-level security and would make the
 * isolation tests pass for the wrong reason. Tests act only through that application role.
 */
#[Group('pgsql')]
abstract class PgTestCase extends TestCase
{
    protected static ?\PDO $admin = null;
    protected static string $hubDb;
    protected static string $siloDb;
    protected static string $appRole;
    protected static string $appPassword;
    /** Maintenance role: may delete, but is still bound by row-level security (not superuser, no BYPASSRLS). */
    protected static string $maintRole;

    public static function setUpBeforeClass(): void
    {
        $dsn = getenv('SILOKIT_TEST_PG_DSN');
        if ($dsn === false || $dsn === '') {
            if (getenv('SILOKIT_REQUIRE_PG') === '1') {
                self::fail('SILOKIT_REQUIRE_PG is set but SILOKIT_TEST_PG_DSN is not: integration tests must run.');
            }
            self::markTestSkipped('PostgreSQL integration tests need SILOKIT_TEST_PG_DSN (CI sets it).');
        }
        if (!\extension_loaded('pdo_pgsql')) {
            self::fail('SILOKIT_TEST_PG_DSN is set but pdo_pgsql is not loaded.');
        }
        $suffix = bin2hex(random_bytes(4));
        self::$hubDb = "silokit_hub_{$suffix}";
        self::$siloDb = "silokit_silo_{$suffix}";
        self::$appRole = "silokit_app_{$suffix}";
        self::$appPassword = bin2hex(random_bytes(12));
        self::$maintRole = "silokit_maint_{$suffix}";

        $root = self::connect($dsn);
        $root->exec('CREATE DATABASE ' . self::$hubDb);
        $root->exec('CREATE DATABASE ' . self::$siloDb);
        $root->exec('CREATE ROLE ' . self::$appRole . " LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD '" . self::$appPassword . "'");
        $root->exec('CREATE ROLE ' . self::$maintRole . " LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD '" . self::$appPassword . "'");

        $migrations = \dirname(__DIR__, 2) . '/database/migrations';
        foreach (['hub' => self::$hubDb, 'silo' => self::$siloDb] as $kind => $db) {
            $pdo = self::connect(self::withDb($dsn, $db));
            (new Migrator())->migrate($pdo, "{$migrations}/{$kind}");
            $pdo->exec('GRANT USAGE ON SCHEMA public TO ' . self::$appRole);
            $pdo->exec('GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO ' . self::$appRole);
            $pdo->exec('REVOKE UPDATE ON silokit_migrations FROM ' . self::$appRole);
            $pdo->exec('GRANT USAGE ON SCHEMA public TO ' . self::$maintRole);
            $pdo->exec('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ' . self::$maintRole);
        }
        $silo = self::connect(self::withDb($dsn, self::$siloDb));
        $silo->exec('REVOKE UPDATE ON silokit_audit_records FROM ' . self::$appRole);
        self::$admin = $silo; // admin on the Silo database: arranges data, bypasses RLS
    }

    public static function tearDownAfterClass(): void
    {
        $dsn = getenv('SILOKIT_TEST_PG_DSN');
        if ($dsn === false || $dsn === '' || !isset(self::$hubDb)) {
            return;
        }
        self::$admin = null; // close it so the databases can be dropped
        gc_collect_cycles();
        $root = self::connect($dsn);
        foreach ([self::$hubDb, self::$siloDb] as $db) {
            $root->exec("DROP DATABASE IF EXISTS {$db} WITH (FORCE)");
        }
        $root->exec('DROP ROLE IF EXISTS ' . self::$appRole);
        $root->exec('DROP ROLE IF EXISTS ' . self::$maintRole);
    }

    /** Application-role connections, keyed by connection name, like production configuration. */
    protected static function appConnections(): PgConnections
    {
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $app = ['username' => self::$appRole, 'password' => self::$appPassword];

        return new PgConnections([
            'silo_main' => ['dsn' => self::withDb($dsn, self::$siloDb)] + $app,
            'hub' => ['dsn' => self::withDb($dsn, self::$hubDb)] + $app,
        ]);
    }

    protected static function tx(?PgConnections $connections = null): SiloTransaction
    {
        return new SiloTransaction($connections ?? self::appConnections());
    }

    /** A verified context for a Silo, pointed at the test Silo database. */
    protected static function context(string $silo, array $roles = ['buyer']): SiloContext
    {
        $c = Contexts::persona($roles, $silo);

        return new SiloContext($c->siloId, $c->principal, $c->requestId, $c->correlationId, $c->security, $c->roles, 'silo_main', $c->membershipVerifiedAt);
    }

    protected static function connect(string $dsn): \PDO
    {
        return new \PDO($dsn, (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'), [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
        ]);
    }

    protected static function withDb(string $dsn, string $db): string
    {
        return preg_match('/dbname=[^;]*/', $dsn) === 1 ? (string) preg_replace('/dbname=[^;]*/', "dbname={$db}", $dsn) : "{$dsn};dbname={$db}";
    }
}
