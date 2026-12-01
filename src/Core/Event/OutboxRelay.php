<?php

declare(strict_types=1);

namespace SiloKit\Core\Event;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Core\Database\SiloTransaction;

/**
 * Publishes one Silo's outbox (contracts outbox-message lifecycle). Run it with a verified context
 * for a service principal scoped to that Silo; a worker opens one context per Silo (spec 3.4).
 *
 *   pending -> publishing (claimed, leased) -> published
 *   publishing -> pending (failed or lease expired, retried with backoff)
 *   publishing -> dead_lettered (attempts exhausted; replay is an operator action with Policy + Audit)
 *
 * UNTESTED against PostgreSQL until the integration suite runs.
 */
final class OutboxRelay
{
    public function __construct(
        private readonly SiloTransaction $tx,
        private readonly Publisher $publisher,
        private readonly int $maxAttempts = 10,
        private readonly int $leaseSeconds = 60,
    ) {
    }

    /** @return array{published: int, retried: int, dead_lettered: int} */
    public function runOnce(SiloContext $context, int $batch = 100): array
    {
        $token = bin2hex(random_bytes(16));
        $claimed = $this->tx->run($context, function (\PDO $pdo) use ($batch, $token): array {
            // Expired leases go back to pending (publishing -> pending) before anything is claimed.
            $pdo->exec("UPDATE silokit_outbox_messages SET status = 'pending', lease_until = NULL, lease_token = NULL, next_attempt_at = now()
                         WHERE status = 'publishing' AND lease_until < now()");
            $q = $pdo->prepare("UPDATE silokit_outbox_messages m
                   SET status = 'publishing', attempts = m.attempts + 1, lease_token = :token,
                       lease_until = now() + make_interval(secs => :lease)
                 WHERE m.event_id IN (
                       SELECT event_id FROM silokit_outbox_messages
                        WHERE status = 'pending' AND next_attempt_at <= now()
                        ORDER BY next_attempt_at, created_at
                        LIMIT :batch
                        FOR UPDATE SKIP LOCKED)
             RETURNING m.event_id, m.event::text AS event, m.attempts");
            $q->bindValue('lease', $this->leaseSeconds, \PDO::PARAM_INT);
            $q->bindValue('batch', $batch, \PDO::PARAM_INT);
            $q->bindValue('token', $token);
            $q->execute();

            return $q->fetchAll();
        });

        $counts = ['published' => 0, 'retried' => 0, 'dead_lettered' => 0];
        foreach ($claimed as $row) {
            try {
                $this->publisher->publish(json_decode($row['event'], true, flags: JSON_THROW_ON_ERROR));
                $this->settle($context, $row['event_id'], $token, "status = 'published', published_at = now(), lease_until = NULL, lease_token = NULL, last_error_code = NULL");
                ++$counts['published'];
            } catch (\Throwable $e) {
                $code = $e instanceof SiloKitException ? $e->errorCode->value : 'PUBLISH_FAILED';
                if ((int) $row['attempts'] >= $this->maxAttempts) {
                    $this->settle($context, $row['event_id'], $token, "status = 'dead_lettered', lease_until = NULL, next_attempt_at = NULL, lease_token = NULL, last_error_code = :code", ['code' => $code]);
                    ++$counts['dead_lettered'];
                } else {
                    // Exponential backoff: 2, 4, 8 … seconds, capped at one hour.
                    $delay = min(3600, 2 ** (int) $row['attempts']);
                    $this->settle($context, $row['event_id'], $token, "status = 'pending', lease_until = NULL, lease_token = NULL, last_error_code = :code,
                        next_attempt_at = now() + make_interval(secs => :delay)", ['code' => $code, 'delay' => $delay]);
                    ++$counts['retried'];
                }
            }
        }

        return $counts;
    }

    /** @param array<string, scalar> $params */
    private function settle(SiloContext $context, string $eventId, string $token, string $set, array $params = []): void
    {
        $this->tx->run($context, function (\PDO $pdo) use ($eventId, $token, $set, $params): void {
            // Only the worker still holding this lease may move the row on. If the lease expired and
            // another worker reclaimed it, this update matches nothing and that worker decides.
            $pdo->prepare("UPDATE silokit_outbox_messages SET {$set} WHERE event_id = :id AND status = 'publishing' AND lease_token = :token")
                ->execute($params + ['id' => $eventId, 'token' => $token]);
        });
    }
}
