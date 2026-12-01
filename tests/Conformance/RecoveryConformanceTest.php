<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Conformance;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Recovery\RecoveryReport;

final class RecoveryConformanceTest extends ContractsTestCase
{
    public function testAFreshReportMatchesThePausedFixture(): void
    {
        $fixture = self::json('fixtures/valid/security__recovery-report__paused.json');
        $report = new RecoveryReport(Id::of(IdType::Recovery, $fixture['recovery_id']), Scope::silo(SiloId::of($fixture['scope']['silo_id'])),
            Timestamp::parse($fixture['incident_at']), Timestamp::parse($fixture['recovered_to']), $fixture['live_money']);
        $c = $report->toContract();
        // Only these differ: the fixture's service_restored_at/RTO describe a later moment.
        unset($c['service_restored_at'], $c['rto_seconds'], $fixture['service_restored_at'], $fixture['rto_seconds']);
        self::assertSame($fixture, $c);
    }

    public function testReportsValidateAgainstTheSchemaAndOperationsMatch(): void
    {
        $schema = self::json('schemas/security/recovery-report.schema.json');
        self::assertSame(RecoveryReport::OPERATIONS, $schema['properties']['operations']['items']['properties']['operation']['enum']);
        self::assertSame(RecoveryReport::CHECKS, $schema['properties']['checks']['required']);

        $r = RecoveryReport::start(Scope::silo(SiloId::of('SILO-MY-FAKA-ZA')), Timestamp::parse('2026-12-01T10:00:00Z'), Timestamp::parse('2026-12-01T09:59:00Z'), false);
        foreach (RecoveryReport::ACCESS_REQUIRES as $check) {
            $r->pass($check);
        }
        $r->enable('access', Timestamp::parse('2026-12-01T10:40:00Z'));
        $validator = new Validator();
        $validator->resolver()->registerPrefix('https://silokit.local/contracts/', self::dir() . '/');
        self::assertTrue($validator->validate(json_decode(json_encode($r->toContract())), 'https://silokit.local/contracts/schemas/security/recovery-report.schema.json')->isValid());
    }
}
