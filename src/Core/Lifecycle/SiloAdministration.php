<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;

/** Hub write port for the Silo registry, control journal, tombstones and workflows. */
interface SiloAdministration
{
    /**
     * Registers a new Silo in `provisioning` with its owner PERSONA, atomically.
     *
     * @throws \RuntimeException when the Silo id is taken
     */
    public function register(SiloId $siloId, string $kind, string $country, string $timezone, string $placementRef, Id $ownerPersonId, Id $ownerPersonaId): void;

    /**
     * Applies the change only if the Silo is still in $change->from at $change->expectedVersion
     * (compare-and-set), bumping the version by one, and writes a Hub audit record for it, together with
     * its control entry, tombstone and events, in one Hub transaction.
     *
     * @throws ConcurrentChange when the Silo's status moved on
     */
    public function apply(SiloChange $change): void;

    /** @return list<Tombstone> */
    public function tombstones(SiloId $siloId): array;

    public function markApplied(Id $tombstoneId, \DateTimeImmutable $at): void;

    /** @param list<array{name: string, target: string, status: string}> $steps */
    public function recordWorkflow(Id $operationId, string $type, SiloId $siloId, string $status, array $steps, Id $correlationId): void;

    public function hasLegalHold(SiloId $siloId): bool;
}
