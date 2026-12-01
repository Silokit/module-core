<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Event\OutboxStore;

/**
 * PostgreSQL outbox store for a Silo (silokit_outbox_messages, inside a SiloTransaction so row-level
 * security applies) or the Hub (silokit_hub_outbox, on the Hub connection). Claims use
 * FOR UPDATE SKIP LOCKED; settles match the lease token. UNTESTED against PostgreSQL until CI runs.
 */
final class PgOutboxStore implements OutboxStore
{
    /** @param \Closure(callable(\PDO): mixed): mixed $inTransaction */
    private function __construct(private readonly string $table, private readonly \Closure $inTransaction)
    {
    }

    public static function silo(SiloTransaction $tx, SiloContext $context): self
    {
        return new self('silokit_outbox_messages', static fn (callable $work): mixed => $tx->run($context, $work));
    }

    public static function hub(\PDO $hub): self
    {
        return new self('silokit_hub_outbox', static function (callable $work) use ($hub): mixed {
            $hub->beginTransaction();
            try {
                $result = $work($hub);
                $hub->commit();

                return $result;
            } catch (\Throwable $e) {
                $hub->rollBack();
                throw $e;
            }
        });
    }

    public function claim(int $batch, string $token, int $leaseSeconds): array
    {
        $rows = ($this->inTransaction)(function (\PDO $pdo) use ($batch, $token, $leaseSeconds): array {
            $pdo->exec("UPDATE {$this->table} SET status = 'pending', lease_until = NULL, lease_token = NULL, next_attempt_at = now()
                         WHERE status = 'publishing' AND lease_until < now()");
            $q = $pdo->prepare("UPDATE {$this->table} m
                   SET status = 'publishing', attempts = m.attempts + 1, lease_token = :token,
                       lease_until = now() + make_interval(secs => :lease)
                 WHERE m.event_id IN (
                       SELECT event_id FROM {$this->table}
                        WHERE status = 'pending' AND next_attempt_at <= now()
                        ORDER BY next_attempt_at, created_at
                        LIMIT :batch
                        FOR UPDATE SKIP LOCKED)
             RETURNING m.event_id, m.event::text AS event, m.attempts");
            $q->bindValue('token', $token);
            $q->bindValue('lease', $leaseSeconds, \PDO::PARAM_INT);
            $q->bindValue('batch', $batch, \PDO::PARAM_INT);
            $q->execute();

            return $q->fetchAll();
        });

        return array_map(static fn (array $r): array => [
            'event_id' => $r['event_id'],
            'event' => json_decode($r['event'], true, flags: JSON_THROW_ON_ERROR),
            'attempts' => (int) $r['attempts'],
        ], $rows);
    }

    public function published(string $eventId, string $token): void
    {
        $this->settle($eventId, $token, "status = 'published', published_at = now(), last_error_code = NULL");
    }

    public function retry(string $eventId, string $token, string $errorCode, int $delaySeconds): void
    {
        $this->settle($eventId, $token, "status = 'pending', last_error_code = :code, next_attempt_at = now() + make_interval(secs => :delay)",
            ['code' => $errorCode, 'delay' => $delaySeconds]);
    }

    public function deadLetter(string $eventId, string $token, string $errorCode): void
    {
        $this->settle($eventId, $token, "status = 'dead_lettered', next_attempt_at = NULL, last_error_code = :code", ['code' => $errorCode]);
    }

    /** @param array<string, scalar> $params */
    private function settle(string $eventId, string $token, string $set, array $params = []): void
    {
        ($this->inTransaction)(function (\PDO $pdo) use ($eventId, $token, $set, $params): void {
            // Only the lease holder may settle; a reclaimed message belongs to its new holder.
            $pdo->prepare("UPDATE {$this->table} SET {$set}, lease_until = NULL, lease_token = NULL
                WHERE event_id = :id AND status = 'publishing' AND lease_token = :token")
                ->execute($params + ['id' => $eventId, 'token' => $token]);
        });
    }
}
