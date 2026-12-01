<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Time\Timestamp;

/**
 * Restores a Silo's data at its placement to a point in time (WAL archive + base backup in
 * production, spec 12.2.1). Operations tooling implements this; Core only orchestrates around it.
 */
interface Restorer
{
    public function restore(SiloId $siloId, string $placementRef, Timestamp $pointInTime): RestoreResult;
}
