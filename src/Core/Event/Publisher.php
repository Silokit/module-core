<?php

declare(strict_types=1);

namespace SiloKit\Core\Event;

/**
 * Delivers one envelope to the broker or consumers. Delivery is at least once: consumers must
 * deduplicate by event_id and record that atomically with their own effect.
 */
interface Publisher
{
    /**
     * @param array<string, mixed> $envelope contract event envelope
     * @throws \Throwable on failure; the relay retries, then dead-letters
     */
    public function publish(array $envelope): void;
}
