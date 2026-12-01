<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Core\Kernel;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Configuration errors fail at boot, before any connection is opened. */
final class KernelConfigTest extends TestCase
{
    public function testInconsistentConfigurationIsRejectedAtBoot(): void
    {
        $conn = ['dsn' => 'pgsql:host=unused', 'username' => '', 'password' => ''];
        foreach ([
            'missing hub' => ['connections' => ['silo' => $conn], 'hub_connection' => 'hub', 'placements' => []],
            'placement on the Hub' => ['connections' => ['hub' => $conn], 'hub_connection' => 'hub', 'placements' => ['pl' => 'hub']],
            'placement to nowhere' => ['connections' => ['hub' => $conn], 'hub_connection' => 'hub', 'placements' => ['pl' => 'silo_x']],
        ] as $case => $config) {
            try {
                Kernel::postgres($config, new Registry([], '0.1.0', '0.2.0'), new FixedClock());
                self::fail("Booted with {$case}.");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
