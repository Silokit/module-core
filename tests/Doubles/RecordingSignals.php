<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;

final class RecordingSignals implements SecuritySignals
{
    /** @var list<string> "type silo attrs" */
    public array $seen = [];
    public SignalDecision $answer = SignalDecision::Allow;
    public bool $down = false;
    /** @var list<string> types answered with Block regardless of $answer */
    public array $blockTypes = [];

    public function observe(string $type, ?SiloId $siloId, array $attributes, ?Money $amount = null): SignalDecision
    {
        $this->seen[] = $type . ' ' . ($siloId?->value ?? '-') . ' ' . json_encode($attributes);
        if ($this->down) {
            throw new \RuntimeException('sniffer dog unavailable');
        }

        return \in_array($type, $this->blockTypes, true) ? SignalDecision::Block : $this->answer;
    }
}
