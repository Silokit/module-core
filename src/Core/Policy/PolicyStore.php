<?php

declare(strict_types=1);

namespace SiloKit\Core\Policy;

use SiloKit\Contracts\Context\SiloContext;

/** Where a Silo's active policy document lives (the Silo database). */
interface PolicyStore
{
    /** @return PolicyDocument|null null when the Silo has no active policy: everything is denied */
    public function activeFor(SiloContext $context): ?PolicyDocument;
}
