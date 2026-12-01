<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\SiloWork;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Event\Outbox;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Database\SiloTransaction;

/**
 * SiloWork on PostgreSQL: one SiloTransaction whose Audit records and Outbox events go through the
 * same connection. Audit appends to a Silo's stream are serialized for the transaction's lifetime
 * (advisory lock) so concurrent financial work can't collide on the hash chain inside a transaction,
 * where a conflict would abort everything. Serialization failures and deadlocks retry the whole unit,
 * at most $attempts times (spec 6.9).
 */
final class PgSiloWork implements SiloWork
{
    private const RETRYABLE = ['40001', '40P01'];

    public function __construct(
        private readonly SiloTransaction $transactions,
        private readonly Clock $clock,
        private readonly int $attempts = 3,
    ) {
        if ($attempts < 1) {
            throw new \InvalidArgumentException('At least one attempt.');
        }
    }

    public function run(SiloContext $context, callable $work): mixed
    {
        for ($attempt = 1; ; ++$attempt) {
            try {
                return $this->transactions->run($context, function (\PDO $pdo) use ($context, $work): mixed {
                    return $work(new class ($pdo, new AuditRecorder(new PgLockedAuditLog($pdo), $this->clock), new PgOutbox($pdo, $context->siloId)) implements WorkTransaction {
                        public function __construct(private readonly \PDO $pdo, private readonly AuditWriter $audit, private readonly Outbox $outbox)
                        {
                        }

                        public function connection(): \PDO
                        {
                            return $this->pdo;
                        }

                        public function audit(): AuditWriter
                        {
                            return $this->audit;
                        }

                        public function outbox(): Outbox
                        {
                            return $this->outbox;
                        }
                    });
                });
            } catch (\PDOException $e) {
                if ($attempt >= $this->attempts || !\in_array((string) $e->getCode(), self::RETRYABLE, true)) {
                    throw $e;
                }
            }
        }
    }
}
