<?php

declare(strict_types=1);

namespace SiloKit\Core\Event;

/**
 * Storage for one outbox (a Silo's or the Hub's), following contracts outbox-message:
 * pending -> publishing -> published | pending (retry) | dead_lettered.
 * Settle calls only take effect while $token still holds the lease.
 */
interface OutboxStore
{
    /**
     * Returns expired leases to pending, then leases up to $batch due messages to $token.
     *
     * @return list<array{event_id: string, event: array<string, mixed>, attempts: int}>
     */
    public function claim(int $batch, string $token, int $leaseSeconds): array;

    public function published(string $eventId, string $token): void;

    public function retry(string $eventId, string $token, string $errorCode, int $delaySeconds): void;

    public function deadLetter(string $eventId, string $token, string $errorCode): void;
}
