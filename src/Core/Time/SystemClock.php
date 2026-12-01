<?php

declare(strict_types=1);

namespace SiloKit\Core\Time;

use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;

final class SystemClock implements Clock
{
    public function now(): Timestamp
    {
        return Timestamp::fromDateTime(new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
    }
}
