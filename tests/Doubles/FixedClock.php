<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;

final class FixedClock implements Clock
{
    public function __construct(public \DateTimeImmutable $at = new \DateTimeImmutable('2026-12-01T10:00:00Z'))
    {
    }

    public function now(): Timestamp
    {
        return Timestamp::fromDateTime($this->at);
    }

    public function advance(int $seconds): void
    {
        $this->at = $this->at->modify("+{$seconds} seconds");
    }
}
