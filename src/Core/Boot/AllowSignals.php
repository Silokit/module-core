<?php

declare(strict_types=1);

namespace SiloKit\Core\Boot;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;

/** Signals with no security module installed: nothing is detected (development only; production requires security). */
final class AllowSignals implements SecuritySignals
{
    public function observe(string $type, ?SiloId $siloId, array $attributes, ?Money $amount = null): SignalDecision
    {
        return SignalDecision::Allow;
    }
}
