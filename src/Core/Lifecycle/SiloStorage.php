<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Identifier\SiloId;

/** Silo-database side of the lifecycle. Both operations are idempotent. */
interface SiloStorage
{
    /** Creates or upgrades the Silo's schema at its placement (additive migrations). */
    public function prepare(SiloId $siloId, string $placementRef): void;

    /**
     * Carries out a tombstone's instruction. Audit and required financial records are retained under
     * restricted retention, never erased by this call (spec 9.2).
     */
    public function apply(Tombstone $tombstone, string $placementRef): void;
}
