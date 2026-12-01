<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Database\MaintenanceTransaction;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Lifecycle\ConcurrentChange;
use SiloKit\Core\Lifecycle\SiloChange;
use SiloKit\Core\Lifecycle\Tombstone;
use SiloKit\Core\Postgres\PgAuditLog;
use SiloKit\Core\Postgres\PgSiloAdministration;
use SiloKit\Core\Postgres\PgSiloStorage;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Spec 14.4: Silo deletion is reapplied after restoration; tombstones are protected. */
final class SiloLifecyclePgTest extends PgTestCase
{
    public function testHubChangesAreCompareAndSetAndTombstonesAreAppendOnly(): void
    {
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $hub = self::connect(self::withDb($dsn, self::$hubDb)); // maintenance role
        $hub->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES ('SILO-LC-A', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'pl-main')");
        $admin = new PgSiloAdministration($hub, new FixedClock());
        $silo = SiloId::of('SILO-LC-A');
        $tombstone = new Tombstone(Id::generate(IdType::Tombstone), $silo, 'silo', 'SILO-LC-A', 'erase', 'plan-za-7y', new \DateTimeImmutable(), null, (string) Id::generate(IdType::Audit));

        $operator = self::context('SILO-PLATFORM', ['platform_operator']);
        $admin->apply(new SiloChange($silo, 1, 'active', 'deleting', Id::generate(IdType::ControlEntry), 'DELETE', 'closing', 'psn_x', $tombstone, [], $operator));
        try {
            $admin->apply(new SiloChange($silo, 1, 'active', 'suspended', Id::generate(IdType::ControlEntry), 'SUSPEND', 'stale', 'psn_y', null, [], $operator));
            self::fail('Stale change applied.');
        } catch (ConcurrentChange) {
        }
        self::assertSame(['deleting', 2], array_values($hub->query("SELECT status, registry_version FROM silokit_silos WHERE silo_id = 'SILO-LC-A'")->fetch(\PDO::FETCH_NUM)));

        self::assertSame(1, (int) $hub->query("SELECT count(*) FROM silokit_hub_audit_records WHERE silo_id = 'SILO-LC-A'")->fetchColumn(), 'one Hub audit record; none for the refused change');
        $admin->markApplied($tombstone->tombstoneId, new \DateTimeImmutable());
        foreach (["UPDATE silokit_tombstones SET instruction = 'retain_restricted'", 'DELETE FROM silokit_tombstones', "UPDATE silokit_control_entries SET reason = 'x'"] as $sql) {
            try {
                $hub->exec($sql);
                self::fail("Allowed: {$sql}");
            } catch (\PDOException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testErasureKeepsAuditAndIsReappliedAfterRestore(): void
    {
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $context = self::context('SILO-LC-B');
        self::tx()->run($context, function (\PDO $p) use ($context): void {
            (new AuditRecorder(new PgAuditLog($p), new FixedClock()))->record($context, 'CREATE', 'order', null, AuditResult::Success);
            $p->exec("INSERT INTO silokit_idempotency_records (silo_id, scope_key, principal_id, operation, key_hash, request_hash, status)
                VALUES ('SILO-LC-B', 'silo:SILO-LC-B', 'psn_x', 'op', 'sha256:" . str_repeat('1', 64) . "', 'sha256:" . str_repeat('2', 64) . "', 'completed')");
        });
        // A non-superuser maintenance role: row-level security still applies, as in production.
        $storage = new PgSiloStorage(new MaintenanceTransaction(new PgConnections(['maint' => ['dsn' => self::withDb($dsn, self::$siloDb),
            'username' => self::$maintRole, 'password' => self::$appPassword]]), ['pl-main' => 'maint']), \dirname(__DIR__, 2) . '/database/migrations/silo');
        $tombstone = new Tombstone(Id::generate(IdType::Tombstone), SiloId::of('SILO-LC-B'), 'silo', 'SILO-LC-B', 'erase', 'plan', new \DateTimeImmutable(), null, 'aud_x');
        $rows = fn (string $table): int => (int) self::$admin->query("SELECT count(*) FROM {$table} WHERE silo_id = 'SILO-LC-B'")->fetchColumn();

        $storage->apply($tombstone, 'pl-main');
        self::assertSame(0, $rows('silokit_idempotency_records'), 'operational data erased');
        self::assertSame(1, $rows('silokit_audit_records'), 'audit retained');

        // A restore brings the row back; re-applying the tombstone removes it again before reopening.
        self::$admin->exec("SELECT set_config('silokit.silo_id', 'SILO-LC-B', false)");
        self::$admin->exec("INSERT INTO silokit_idempotency_records (silo_id, scope_key, principal_id, operation, key_hash, request_hash, status)
            VALUES ('SILO-LC-B', 'silo:SILO-LC-B', 'psn_x', 'op', 'sha256:" . str_repeat('1', 64) . "', 'sha256:" . str_repeat('2', 64) . "', 'completed')");
        self::$admin->exec("SELECT set_config('silokit.silo_id', '', false)");
        self::assertSame(1, $rows('silokit_idempotency_records'));
        $storage->apply($tombstone, 'pl-main');
        self::assertSame(0, $rows('silokit_idempotency_records'));
    }
}
