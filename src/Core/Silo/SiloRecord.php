<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Identifier\SiloId;

/** Hub Silo registry entry (contracts `silo/silo`). placementRef is opaque, never a connection string. */
final class SiloRecord
{
    public function __construct(
        public readonly SiloId $siloId,
        public readonly string $status,
        public readonly string $placementRef,
    ) {
    }
}
