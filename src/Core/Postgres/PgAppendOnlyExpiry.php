<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\AppendOnlyExpiry;
use SiloKit\Contracts\Database\SiloWork;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;

/**
 * AppendOnlyExpiry on PostgreSQL (D70). Silo migration 0007's guard lets a DELETE through only for a marked table's
 * rows older than its `keep`, while `silokit.expiring` names that table; this sets it for its own transaction only.
 */
final class PgAppendOnlyExpiry implements AppendOnlyExpiry
{
    /** @param \Closure(): \PDO $hub */
    public function __construct(
        private readonly SiloWork $work,
        private readonly Authorization $authorization,
        private readonly \Closure $hub,
    ) {
    }

    public function expire(SiloContext $operator, string $table, int $limit = 10000): int
    {
        if (preg_match('/^[a-z][a-z0-9_]{1,62}$/D', $table) !== 1 || str_starts_with($table, 'silokit_')) {
            throw ContractViolation::validation('Name an application table.');
        }
        if ($limit < 1 || $limit > 100000) {
            throw ContractViolation::validation('Expire 1–100,000 rows at a time.');
        }
        $held = ($this->hub)()->prepare('SELECT 1 FROM silokit_legal_holds WHERE silo_id = :silo AND released_at IS NULL LIMIT 1');
        $held->execute(['silo' => $operator->siloId->value]);
        if ($held->fetchColumn() !== false) {
            throw new SiloKitException(ErrorCode::InvalidTransition, 'no_legal_holds: the Silo has a legal hold, so nothing expires.');
        }

        return $this->work->run($operator, function (WorkTransaction $tx) use ($operator, $table, $limit): int {
            $this->authorization->authorize(new PolicyRequest($operator, 'EXPIRE', $table, null, ['limit' => $limit]));
            $pdo = $tx->connection();
            $q = $pdo->prepare("SELECT at_column, (now() - keep)::text AS cut_off, keep::text AS keep FROM silokit_append_only_expiry_of(:t)");
            $q->execute(['t' => $table]);
            $rule = $q->fetch(\PDO::FETCH_ASSOC) ?: throw new SiloKitException(ErrorCode::ResourceNotFound, "{$table} does not expire.");
            $column = '"' . str_replace('"', '""', (string) $rule['at_column']) . '"';
            $pdo->prepare("SELECT set_config('silokit.expiring', :t, true)")->execute(['t' => $table]);
            $delete = $pdo->prepare("DELETE FROM {$table} WHERE ctid IN (SELECT ctid FROM {$table} WHERE {$column} < CAST(:cut AS timestamptz) ORDER BY {$column} LIMIT :n)");
            $delete->bindValue('cut', $rule['cut_off']);
            $delete->bindValue('n', $limit, \PDO::PARAM_INT);
            $delete->execute();
            $deleted = $delete->rowCount();
            $pdo->query("SELECT set_config('silokit.expiring', '', true)");
            $tx->audit()->record($operator, 'EXPIRE', $table, null, AuditResult::Success, "Rows older than {$rule['keep']} expired (D70).",
                after: ['cut_off' => $rule['cut_off'], 'deleted' => $deleted]);

            return $deleted;
        });
    }
}
