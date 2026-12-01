<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

use SiloKit\Contracts\Event\EventEnvelope;

/** Hub module registry records (contracts module/installation). */
interface InstallationStore
{
    /** Upserts the record; any event commits with it. @param array<string, mixed> $installation */
    public function save(array $installation, ?EventEnvelope $event = null): void;
}
