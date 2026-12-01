<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Core\Kernel;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Operations;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Operations configuration is validated at construction, before any connection opens. */
final class OperationsConfigTest extends TestCase
{
    public function testPrivilegedConnectionsMustBeSeparateAndConfigured(): void
    {
        $c = ['dsn' => 'pgsql:host=unused', 'username' => '', 'password' => ''];
        $base = ['connections' => ['hub' => $c, 'hub_admin' => $c, 'silo_admin' => $c], 'hub_connection' => 'hub',
            'hub_maintenance_connection' => 'hub_admin', 'maintenance' => ['pl-1' => 'silo_admin'], 'placements' => []];
        $kernel = Kernel::postgres($base, new Registry([], '0.1.0', '0.2.0'), new FixedClock());
        new Operations($base, $kernel, new FixedClock());
        $this->addToAssertionCount(1);

        foreach ([
            'maintenance on the app role' => ['hub_maintenance_connection' => 'hub'],
            'unknown maintenance' => ['hub_maintenance_connection' => 'nope'],
            'silo maintenance on hub admin' => ['maintenance' => ['pl-1' => 'hub_admin']],
            'silo maintenance unknown' => ['maintenance' => ['pl-1' => 'nope']],
        ] as $case => $change) {
            try {
                new Operations($change + $base, $kernel, new FixedClock());
                self::fail("Accepted: {$case}");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
