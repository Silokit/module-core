<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;

/**
 * One atomic Hub change: a registry status transition plus the control entry, tombstone, events and
 * Hub audit record that must commit with it (no distributed transaction is assumed, spec 3.6).
 */
final class SiloChange
{
    /** @param list<EventEnvelope> $events */
    public function __construct(
        public readonly SiloId $siloId,
        /** The registry version this change was decided on; apply() writes expectedVersion + 1. */
        public readonly int $expectedVersion,
        public readonly string $from,
        public readonly string $to,
        public readonly ?Id $controlEntryId,
        public readonly string $action,
        public readonly string $reason,
        public readonly string $actorRef,
        public readonly ?Tombstone $tombstone = null,
        public readonly array $events = [],
        /** The operator, for the Hub audit record written in the same transaction. */
        public readonly ?SiloContext $actor = null,
    ) {
    }
}
