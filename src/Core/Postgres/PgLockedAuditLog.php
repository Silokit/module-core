<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Audit\AuditLog;

/**
 * A Silo audit stream used inside a larger transaction: reading the head takes a transaction-scoped
 * advisory lock on the stream, held until COMMIT or ROLLBACK, so the next sequence number can't be
 * taken by a concurrent transaction.
 */
final class PgLockedAuditLog implements AuditLog
{
    private readonly PgAuditLog $log;

    public function __construct(private readonly \PDO $pdo)
    {
        if (!$pdo->inTransaction()) {
            throw new \LogicException('PgLockedAuditLog is only used inside a transaction.');
        }
        $this->log = new PgAuditLog($pdo);
    }

    public function head(Scope $stream): ?array
    {
        $this->pdo->prepare("SELECT pg_advisory_xact_lock(hashtextextended('silokit.audit:' || :s, 0))")->execute(['s' => $stream->siloId?->value ?? 'hub']);

        return $this->log->head($stream);
    }

    public function append(Scope $stream, array $record): void
    {
        $this->log->append($stream, $record);
    }
}
