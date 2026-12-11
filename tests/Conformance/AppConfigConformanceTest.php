<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Conformance;

use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Core\Config\AppConfig;

final class AppConfigConformanceTest extends ContractsTestCase
{
    public function testEverySilokitConfigFixtureIsAcceptedOrRejectedAsTheContractSays(): void
    {
        $entries = array_filter(self::yaml('fixtures/index.yaml')['fixtures'], static fn (array $e): bool => $e['schema'] === 'schemas/module/silokit-config.schema.json');
        self::assertCount(9, $entries); // D53 added application id and migrations
        foreach ($entries as $entry) {
            try {
                AppConfig::fromArray(self::json('fixtures/' . $entry['file']));
                $accepted = true;
            } catch (ContractViolation) {
                $accepted = false;
            }
            self::assertSame($entry['valid'], $accepted, $entry['file']);
        }
    }

    public function testOtherShapeRulesHold(): void
    {
        $ok = self::json('fixtures/valid/module__silokit-config__production.json');
        foreach ([
            ['application' => ['name' => 'x', 'source_directory' => 'vendor/silokit']],
            ['application' => ['name' => 'x', 'source_directory' => 'src/../vendor']],
            ['modules' => [['name' => 'stokvel', 'version' => '^1.0']]],
            ['modules' => [['name' => 'stokvel', 'version' => '1.0.0'], ['name' => 'stokvel', 'version' => '1.0.1']]],
            ['environment' => 'prod'],
            ['application' => ['name' => 'x', 'id' => 'auth', 'source_directory' => 'src/X']], // a module's name (rule application.tables)
            ['application' => ['name' => 'x', 'id' => 'silokit_x', 'source_directory' => 'src/X']],
            ['extra' => true],
        ] as $change) {
            try {
                AppConfig::fromArray($change + $ok);
                self::fail('Accepted ' . json_encode($change));
            } catch (ContractViolation) {
                $this->addToAssertionCount(1);
            }
        }
        $dev = AppConfig::fromArray(['environment' => 'development', 'security_mode' => 'puppy', 'modules' => [['name' => 'stokvel', 'version' => '1.2.0']]] + $ok);
        self::assertSame(['stokvel' => '1.2.0'], $dev->modules);
    }
}
