<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Core\Database\Migrator;

final class MigratorTest extends TestCase
{
    public function testShippedMigrationsAreAdditive(): void
    {
        $files = glob(\dirname(__DIR__, 2) . '/database/migrations/*/*.sql');
        self::assertNotEmpty($files);
        foreach ($files as $file) {
            self::assertSame([], Migrator::violations((string) file_get_contents($file)), basename($file));
        }
    }

    public function testDestructiveStatementsAreRefused(): void
    {
        foreach ([
            'DROP TABLE silokit_audit_records;' => 'DROP',
            'ALTER TABLE t DROP COLUMN c;' => 'DROP',
            'ALTER TABLE t RENAME COLUMN a TO b;' => 'RENAME',
            'ALTER TABLE t ALTER COLUMN c TYPE bigint;' => 'column type change',
            "TRUNCATE silokit_outbox_messages;" => 'TRUNCATE',
            'DELETE FROM silokit_personas;' => 'DELETE',
            'ALTER TABLE t DISABLE ROW LEVEL SECURITY;' => 'disabling row-level security',
            'ALTER TABLE t NO FORCE ROW LEVEL SECURITY;' => 'unforcing row-level security',
            'ALTER ROLE app BYPASSRLS;' => 'BYPASSRLS',
        ] as $sql => $reason) {
            self::assertContains($reason, Migrator::violations($sql), $sql);
        }
        // A "--" inside a string must not hide what follows it.
        self::assertContains('DROP', Migrator::violations("SELECT '--'; DROP TABLE silokit_audit_records;"));
        self::assertSame([], Migrator::violations("-- the app role must not have BYPASSRLS\nCREATE TABLE t (id int);"));
        // Trigger definitions that mention TRUNCATE or DELETE as events are fine.
        self::assertSame([], Migrator::violations("CREATE TRIGGER x BEFORE UPDATE OR DELETE ON t FOR EACH ROW EXECUTE FUNCTION f();\nCREATE TRIGGER y BEFORE TRUNCATE ON t FOR EACH STATEMENT EXECUTE FUNCTION f();"));
    }

    public function testNamespacesAreModulesOrApplications(): void
    {
        foreach (['module:Ecommerce', 'app:', 'core:x', 'module:a', 'app:My_app', 'app:x/../y'] as $bad) {
            try {
                (new Migrator())->migrate($this->createStub(\PDO::class), __DIR__, $bad);
                self::fail("accepted namespace {$bad}");
            } catch (\InvalidArgumentException $e) {
                self::assertStringContainsString("'app:<name>'", $e->getMessage());
            }
        }
    }

    public function testApplicationIdsAreCheckedBeforeAnythingRuns(): void
    {
        $this->expectException(\SiloKit\Contracts\Error\ContractViolation::class);
        (new Migrator())->migrate($this->createStub(\PDO::class), __DIR__, 'app:silokit'); // SiloKit's own prefix
    }
}
