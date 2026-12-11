<?php

declare(strict_types=1);

namespace SiloKit\Core\Database;

use SiloKit\Contracts\Application\ApplicationRules;

/**
 * Applies `NNNN_name.sql` files in order, each in its own transaction, recording a checksum.
 * Migrations only add (spec 3.6): destructive statements are refused before anything runs, and an
 * applied migration whose file has changed stops the run.
 *
 * Modules migrate in their own namespace ("module:ecommerce"), applications in theirs ("app:myapp"; D53: Silo
 * databases only, and rules application.* on each file and on the tables it leaves),
 * so their ids never collide with Core's
 * or each other's. In a Silo database, every migration must leave every table that has a silo_id
 * column under Core's forced row-level security (silokit_unprotected_tables(), silo migration 0004);
 * otherwise it is rolled back.
 */
final class Migrator
{
    private const FORBIDDEN = [
        '/\bDROP\s+(TABLE|COLUMN|SCHEMA|INDEX|VIEW|TYPE|FUNCTION|TRIGGER|POLICY|CONSTRAINT|DATABASE)\b/i' => 'DROP',
        '/\bRENAME\b/i' => 'RENAME',
        '/\bALTER\s+COLUMN\s+\S+\s+(SET\s+DATA\s+)?TYPE\b/i' => 'column type change',
        '/^\s*TRUNCATE\b/im' => 'TRUNCATE',
        '/\bDELETE\s+FROM\b/i' => 'DELETE',
        '/\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i' => 'disabling row-level security',
        '/\bNO\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b/i' => 'unforcing row-level security',
        '/\bBYPASSRLS\b/i' => 'BYPASSRLS',
    ];

    /** @return list<string> reasons the SQL is not additive; empty when it is */
    public static function violations(string $sql): array
    {
        // Ignore whole-line comments only. Stripping from any "--" would let "SELECT '--'; DROP ..."
        // hide a statement inside what looks like a comment.
        $sql = (string) preg_replace('/^\s*--.*$/m', '', $sql);
        $found = [];
        foreach (self::FORBIDDEN as $pattern => $reason) {
            if (preg_match($pattern, $sql) === 1) {
                $found[] = $reason;
            }
        }

        return $found;
    }

    /**
     * @return list<string> migrations applied by this run
     * @throws \RuntimeException on a destructive migration, a changed applied migration or a bad name
     */
    public function migrate(\PDO $pdo, string $directory, string $namespace = ''): array
    {
        if ($namespace !== '' && preg_match('/^(module|app):[a-z][a-z0-9_-]{1,63}$/D', $namespace) !== 1) {
            throw new \InvalidArgumentException("Migration namespace must be 'module:<name>' or 'app:<name>'.");
        }
        $prefix = $namespace === '' ? '' : "{$namespace}/";
        // D53: an application's migrations follow rules application.* on top of the additive ones.
        $application = str_starts_with($namespace, 'app:') ? ApplicationRules::checkId(substr($namespace, 4)) : null;
        $files = glob(rtrim($directory, '/') . '/*.sql') ?: [];
        sort($files, SORT_STRING);
        $migrations = [];
        foreach ($files as $file) {
            $id = basename($file, '.sql');
            if (preg_match('/^\d{4}_[a-z0-9_]+$/D', $id) !== 1) {
                throw new \RuntimeException("Migration file name '{$id}' must be NNNN_name.sql.");
            }
            $sql = (string) file_get_contents($file);
            if (($v = self::violations($sql)) !== []) {
                throw new \RuntimeException("Migration {$id} is not additive: " . implode(', ', $v) . '.');
            }
            if ($application !== null && ($v = ApplicationRules::statementViolations($application, $sql)) !== []) {
                throw new \RuntimeException("Migration {$prefix}{$id} breaks rule application.tables: " . implode(', ', $v) . '.');
            }
            $migrations[$prefix . $id] = ['sql' => $sql, 'checksum' => hash('sha256', $sql)];
        }

        $pdo->exec('CREATE TABLE IF NOT EXISTS silokit_migrations (id text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())');
        $applied = array_filter($pdo->query('SELECT id, checksum FROM silokit_migrations')->fetchAll(\PDO::FETCH_KEY_PAIR),
            static fn (string $id): bool => $prefix === '' ? !str_contains($id, '/') : str_starts_with($id, $prefix), ARRAY_FILTER_USE_KEY);
        foreach ($applied as $id => $checksum) {
            if (!isset($migrations[$id])) {
                throw new \RuntimeException("Applied migration {$id} is missing from {$directory}.");
            }
            if (!hash_equals($checksum, $migrations[$id]['checksum'])) {
                throw new \RuntimeException("Applied migration {$id} has changed. Add a new migration instead.");
            }
        }

        if ($application !== null && $pdo->query("SELECT to_regproc('silokit_append_only') IS NOT NULL")->fetchColumn() !== true) {
            throw new \RuntimeException('Application migrations run on Silo databases only, after Core\'s silo migrations (D53).');
        }
        $ran = [];
        foreach ($migrations as $id => $m) {
            if (isset($applied[$id])) {
                continue;
            }
            $pdo->beginTransaction();
            try {
                $pdo->exec($m['sql']);
                self::assertSilosIsolated($pdo, $id);
                if ($application !== null) {
                    self::assertApplicationTables($pdo, $application, $id);
                }
                $pdo->prepare('INSERT INTO silokit_migrations (id, checksum) VALUES (?, ?)')->execute([$id, $m['checksum']]);
                $pdo->commit();
            } catch (\Throwable $e) {
                $pdo->rollBack();
                throw $e;
            }
            $ran[] = $id;
        }

        return $ran;
    }

    /** Rule application.tables after the migration: each of the application's tables has silo_id and Core's isolation. */
    private static function assertApplicationTables(\PDO $pdo, string $application, string $id): void
    {
        $q = $pdo->prepare(
            "SELECT c.relname AS table,
                    EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'silo_id' AND NOT a.attisdropped) AS silo_id,
                    (c.relrowsecurity AND c.relforcerowsecurity
                     AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'silokit_silo_isolation')) AS protected
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = current_schema()
              WHERE c.relkind IN ('r', 'p') AND left(c.relname, length(:p)) = :p",
        );
        $q->execute(['p' => $application . '_']);
        $tables = array_map(static fn (array $r): array => ['table' => $r['table'], 'silo_id' => (bool) $r['silo_id'], 'protected' => (bool) $r['protected']],
            $q->fetchAll(\PDO::FETCH_ASSOC));
        if (($v = ApplicationRules::tableViolations($application, $tables)) !== []) {
            throw new \RuntimeException("Migration {$id} breaks rule application.tables: " . implode(', ', $v)
                . '. Every application table has silo_id and silokit_protect_table().');
        }
    }

    private static function assertSilosIsolated(\PDO $pdo, string $id): void
    {
        if ($pdo->query("SELECT to_regproc('silokit_unprotected_tables') IS NOT NULL")->fetchColumn() !== true) {
            return; // the Hub database, or a Silo database before silo migration 0004
        }
        $unprotected = $pdo->query('SELECT * FROM silokit_unprotected_tables()')->fetchAll(\PDO::FETCH_COLUMN);
        if ($unprotected !== []) {
            throw new \RuntimeException("Migration {$id} leaves tables without Silo isolation: " . implode(', ', $unprotected)
                . ". Call silokit_protect_table() for each.");
        }
    }
}
