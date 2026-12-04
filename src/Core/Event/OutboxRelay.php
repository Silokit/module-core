<?php

declare(strict_types=1);

namespace SiloKit\Core\Event;

use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Event\BrokerPublisher;

/**
 * Publishes one outbox. Delivery is at least once: consumers deduplicate by event_id.
 * Failures retry with exponential backoff (2, 4, 8 … s, capped at an hour) and dead-letter after
 * $maxAttempts; replaying a dead letter is an operator action under Policy and Audit.
 */
final class OutboxRelay
{
    public function __construct(
        private readonly OutboxStore $store,
        private readonly BrokerPublisher $publisher,
        private readonly int $maxAttempts = 10,
        private readonly int $leaseSeconds = 60,
    ) {
        if ($maxAttempts < 1 || $leaseSeconds < 1) {
            throw new \InvalidArgumentException('maxAttempts and leaseSeconds must be positive.');
        }
    }

    /** @return array{published: int, retried: int, dead_lettered: int} */
    public function runOnce(int $batch = 100): array
    {
        $token = bin2hex(random_bytes(16));
        $counts = ['published' => 0, 'retried' => 0, 'dead_lettered' => 0];

        foreach ($this->store->claim($batch, $token, $this->leaseSeconds) as $message) {
            try {
                $this->publisher->publish($message['event']);
                $this->store->published($message['event_id'], $token);
                ++$counts['published'];
            } catch (\Throwable $e) {
                $code = $e instanceof SiloKitException ? $e->errorCode->value : 'PUBLISH_FAILED';
                if ($message['attempts'] >= $this->maxAttempts) {
                    $this->store->deadLetter($message['event_id'], $token, $code);
                    ++$counts['dead_lettered'];
                } else {
                    $this->store->retry($message['event_id'], $token, $code, self::backoff($message['attempts']));
                    ++$counts['retried'];
                }
            }
        }

        return $counts;
    }

    public static function backoff(int $attempts): int
    {
        return min(3600, 2 ** min(max($attempts, 1), 12));
    }
}
