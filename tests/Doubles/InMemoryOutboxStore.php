<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Core\Event\OutboxStore;

/** Test double with the same lease and token rules as PgOutboxStore, on an explicit clock. */
final class InMemoryOutboxStore implements OutboxStore
{
    /** @var array<string, array{event: array<string, mixed>, status: string, attempts: int, due: int, lease_until: ?int, token: ?string, error: ?string}> */
    public array $messages = [];
    public int $now = 0;

    public function add(string $eventId, array $event): void
    {
        $this->messages[$eventId] = ['event' => $event, 'status' => 'pending', 'attempts' => 0, 'due' => $this->now, 'lease_until' => null, 'token' => null, 'error' => null];
    }

    public function claim(int $batch, string $token, int $leaseSeconds): array
    {
        foreach ($this->messages as &$m) {
            if ($m['status'] === 'publishing' && $m['lease_until'] < $this->now) {
                [$m['status'], $m['lease_until'], $m['token'], $m['due']] = ['pending', null, null, $this->now];
            }
        }
        unset($m);
        $claimed = [];
        foreach ($this->messages as $id => &$m) {
            if (\count($claimed) < $batch && $m['status'] === 'pending' && $m['due'] <= $this->now) {
                [$m['status'], $m['token'], $m['lease_until']] = ['publishing', $token, $this->now + $leaseSeconds];
                ++$m['attempts'];
                $claimed[] = ['event_id' => $id, 'event' => $m['event'], 'attempts' => $m['attempts']];
            }
        }

        return $claimed;
    }

    public function published(string $eventId, string $token): void
    {
        $this->settle($eventId, $token, 'published', null, null);
    }

    public function retry(string $eventId, string $token, string $errorCode, int $delaySeconds): void
    {
        $this->settle($eventId, $token, 'pending', $errorCode, $this->now + $delaySeconds);
    }

    public function deadLetter(string $eventId, string $token, string $errorCode): void
    {
        $this->settle($eventId, $token, 'dead_lettered', $errorCode, null);
    }

    private function settle(string $id, string $token, string $status, ?string $error, ?int $due): void
    {
        $m = &$this->messages[$id];
        if ($m['status'] !== 'publishing' || $m['token'] !== $token) {
            return; // not the lease holder
        }
        [$m['status'], $m['error'], $m['token'], $m['lease_until']] = [$status, $error, null, null];
        if ($due !== null) {
            $m['due'] = $due;
        }
    }
}
