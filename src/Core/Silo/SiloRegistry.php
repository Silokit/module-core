<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Identifier\SiloId;

interface SiloRegistry
{
    public function find(SiloId $siloId): ?SiloRecord;
}
