<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Event\Outbox;
use SiloKit\Contracts\Identifier\SiloId;

/**
 * Transactional outbox (spec 7.1). Construct it with the PDO of the *current* SiloTransaction:
 * the event row commits or rolls back with the business change. Refuses to write outside a
 * transaction or for another Silo. UNTESTED against PostgreSQL until the integration suite runs.
 */
final class PgOutbox implements Outbox
{
    public function __construct(private readonly \PDO $pdo, private readonly SiloId $siloId)
    {
    }

    public function add(EventEnvelope $event): void
    {
        if (!$this->pdo->inTransaction()) {
            throw new \LogicException('Outbox writes must join the business transaction.');
        }
        if ($event->scope->isHub() || !$event->scope->siloId->equals($this->siloId)) {
            throw new \LogicException('Event scope must be this Silo.');
        }

        $this->pdo->prepare('INSERT INTO silokit_outbox_messages (silo_id, event_id, event) VALUES (:silo, :id, :event::jsonb)')
            ->execute([
                'silo' => $this->siloId->value,
                'id' => $event->eventId->value,
                'event' => json_encode($event->toContract(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            ]);
    }
}
