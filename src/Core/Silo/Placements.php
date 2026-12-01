<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

/**
 * Resolves a Silo's opaque placement reference to the name of a configured database connection
 * (spec 3.3 step 4). Credentials stay in configuration and the vault, never in the registry.
 */
interface Placements
{
    /** @return string|null connection name, or null when the placement isn't configured here */
    public function connectionFor(string $placementRef): ?string;
}
