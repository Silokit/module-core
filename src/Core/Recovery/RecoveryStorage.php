<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Identifier\SiloId;

/** Post-restore reconciliation of Core's Silo tables. Both are idempotent. */
interface RecoveryStorage
{
    /** in_progress idempotency records → needs_reconciliation: their outcome is unknown, never re-run. @return int records moved */
    public function reconcileIdempotency(SiloId $siloId, string $placementRef): int;

    /** publishing outbox messages → pending: delivery is at least once and consumers deduplicate. @return int */
    public function reconcileOutbox(SiloId $siloId, string $placementRef): int;

    /** @return list<array<string, mixed>> the Silo's audit stream from sequence 1, objects kept as objects */
    public function auditStream(SiloId $siloId, string $placementRef): array;
}
