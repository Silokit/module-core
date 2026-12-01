<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Identifier\Id;

/** Hub port: service principal registry (spec 3.4). */
interface ServicePrincipalDirectory
{
    public function find(Id $servicePrincipalId): ?ServicePrincipalGrant;
}
