<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Conformance;

use SiloKit\Core\Change\SensitiveChanges;

/**
 * The change types Core accepts are the contracts' (deployment/change, propose-change-request), and the
 * Hub migrations seed exactly those rows in the lookup table (D49), so a type the contracts add is a
 * failing test until both the code and a migration follow.
 */
final class ChangeTypesConformanceTest extends ContractsTestCase
{
    public function testCoreAcceptsExactlyTheContractsChangeTypes(): void
    {
        $types = SensitiveChanges::TYPES;
        sort($types);
        foreach (['schemas/deployment/change.schema.json', 'schemas/deployment/propose-change-request.schema.json'] as $schema) {
            $enum = self::json($schema)['properties']['type']['enum'];
            sort($enum);
            self::assertSame($enum, $types, $schema);
        }
    }

    public function testTheHubMigrationsSeedExactlyThoseTypes(): void
    {
        $seeded = [];
        $checks = 0;
        foreach (glob(\dirname(__DIR__, 2) . '/database/migrations/hub/*.sql') as $file) {
            $sql = (string) file_get_contents($file);
            preg_match_all('/INSERT INTO silokit_change_types \(type\) VALUES ([^;]+);/', $sql, $m);
            foreach ($m[1] as $values) {
                preg_match_all("/\('([a-z0-9_]+)'\)/", $values, $v);
                array_push($seeded, ...$v[1]);
            }
            $checks += preg_match_all("/CHECK \(type IN \([^)]*'production_deployment'/", $sql);
        }
        self::assertSame(0, $checks, 'no CHECK lists change types: the lookup table does');
        self::assertSame(\count($seeded), \count(array_unique($seeded)), 'each type is added once');
        $types = SensitiveChanges::TYPES;
        sort($types);
        sort($seeded);
        self::assertSame($types, $seeded);
    }
}
