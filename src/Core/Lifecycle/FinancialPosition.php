<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Identifier\SiloId;

/** Supplied by the financial module (module-ecommerce). Answers must come from authoritative records. */
interface FinancialPosition
{
    public function hasUnsettledFunds(SiloId $siloId): bool;

    public function hasOpenDisputes(SiloId $siloId): bool;
}
