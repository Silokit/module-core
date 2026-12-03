<?php

declare(strict_types=1);

namespace SiloKit\Core\Database;

/**
 * Applies `NNNN_name.sql` files in order, each in its own transaction, recording a checksum.
 * Migrations only add (spec 3.6): destructive statements are refused before anything runs, and an
 * applied migration whose file has changed stops the run.
 *
 * Modules migrate in their own namespace ("module:ecommerce"), applications in theirs ("app:myapp"),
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
        if ($namespace !== '' && preg_match('/^(module|app):[a-z][a-z0-9-]{1,63}$/D', $namespace) !== 1) {
            throw new \InvalidArgumentException("Migration namespace must be 'module:<name>' or 'app:<name>'.");
        }
        $prefix = $namespace === '' ? '' : "{$namespace}/";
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

        $ran = [];
        foreach ($migrations as $id => $m) {
            if (isset($applied[$id])) {
                continue;
            }
            $pdo->beginTransaction();
            try {
                $pdo->exec($m['sql']);
                self::assertSilosIsolated($pdo, $id);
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
