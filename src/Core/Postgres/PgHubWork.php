<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\HubWork;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Event\Outbox;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Audit\AuditLog;
use SiloKit\Core\Audit\AuditRecorder;

/**
 * A module's Hub unit of work (contracts HubWork; D52 A4): one transaction on the Hub's application
 * connection, with the Hub audit stream (its chain locked for the rest of the transaction, as Silo audit
 * is) and the Hub outbox (events of Hub scope only). Serialization failures and deadlocks are retried.
 */
final class PgHubWork implements HubWork
{
    private const RETRYABLE = ['40001', '40P01'];

    private bool $running = false;

    /** @param \Closure(): \PDO $hub */
    public function __construct(private readonly \Closure $hub, private readonly Clock $clock, private readonly int $attempts = 3)
    {
    }

    public function run(SiloContext $context, callable $work): mixed
    {
        if ($this->running) {
            throw new \LogicException('A Hub unit of work is already running; nested work would split its transaction.');
        }
        $this->running = true;
        try {
            for ($attempt = 1; ; ++$attempt) {
                $pdo = ($this->hub)();
                $pdo->beginTransaction();
                try {
                    $result = $work(self::transaction($pdo, $this->clock));
                    $pdo->commit();

                    return $result;
                } catch (\Throwable $e) {
                    if ($pdo->inTransaction()) {
                        $pdo->rollBack();
                    }
                    if (!$e instanceof \PDOException || $attempt >= $this->attempts || !\in_array((string) $e->getCode(), self::RETRYABLE, true)) {
                        throw $e;
                    }
                }
            }
        } finally {
            $this->running = false;
        }
    }

    /** The Hub audit stream and outbox on a transaction someone else opened (PgPersonDirectory's idempotent work). */
    public static function transactionOn(\PDO $pdo, Clock $clock): WorkTransaction
    {
        return self::transaction($pdo, $clock);
    }

    private static function transaction(\PDO $pdo, Clock $clock): WorkTransaction
    {
        $log = new class ($pdo) implements AuditLog {
            private readonly PgHubAuditLog $log;

            public function __construct(private readonly \PDO $pdo)
            {
                $this->log = new PgHubAuditLog($pdo);
            }

            public function head(Scope $stream): ?array
            {
                $this->pdo->exec("SELECT pg_advisory_xact_lock(hashtextextended('silokit.audit:hub', 0))");

                return $this->log->head($stream);
            }

            public function append(Scope $stream, array $record): void
            {
                $this->log->append($stream, $record);
            }
        };
        $audit = new class (new AuditRecorder($log, $clock)) implements AuditWriter {
            public function __construct(private readonly AuditRecorder $recorder)
            {
            }

            public function record(SiloContext $context, string $action, string $resourceType, ?string $resourceId, AuditResult $result,
                ?string $reason = null, ?array $before = null, ?array $after = null, ?Effect $decision = null, ?string $policyVersion = null): string
            {
                return $this->recorder->recordToStream(Scope::hub(), $context, $context->siloId, $action, $resourceType, $resourceId,
                    $result, $reason, $before, $after, $decision, $policyVersion);
            }
        };
        $outbox = new class ($pdo) implements Outbox {
            public function __construct(private readonly \PDO $pdo)
            {
            }

            public function add(EventEnvelope $event): void
            {
                if (!$event->scope->isHub()) {
                    throw new \LogicException('The Hub outbox takes Hub-scoped events only.');
                }
                $this->pdo->prepare('INSERT INTO silokit_hub_outbox (event_id, event) VALUES (:id, :event::jsonb)')->execute([
                    'id' => $event->eventId->value,
                    'event' => json_encode($event->toContract(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                ]);
            }
        };

        return new class ($pdo, $audit, $outbox) implements WorkTransaction {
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
        };
    }
}
