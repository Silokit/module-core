<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Conformance;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Audit\Redactor;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;

final class AuditConformanceTest extends ContractsTestCase
{
    public function testRecorderOutputValidatesAgainstTheAuditRecordSchema(): void
    {
        $log = new InMemoryAuditLog();
        $recorder = new AuditRecorder($log, new FixedClock());
        $recorder->record(Contexts::persona(['buyer']), 'REFUND', 'escrow', 'esc_01J00000000000000000000001', AuditResult::Denied,
            'no_matching_allow', ['held' => '10000'], [], Effect::Deny, '1.0.0');
        $recorder->record(Contexts::service(Id::generate(IdType::ServicePrincipal)), 'PUBLISH', 'outbox', null, AuditResult::Success);

        $validator = new Validator();
        $validator->resolver()->registerPrefix('https://silokit.local/contracts/', self::dir() . '/');
        foreach ($log->streams['silo:SILO-MY-FAKA-ZA'] as $json) {
            $result = $validator->validate(json_decode($json, false), 'https://silokit.local/contracts/schemas/audit/record.schema.json');
            self::assertTrue($result->isValid(), $json . "\n" . print_r($result->error()?->subErrors() ? array_map(static fn ($e) => $e->message() . ' at ' . implode('/', $e->data()->fullPath()), $result->error()->subErrors()) : $result->error()?->message(), true));
        }
    }

    public function testRedactionPatternsMatchNeverLog(): void
    {
        self::assertSame(self::json('security/never-log.json')['forbidden_field_name_patterns'], Redactor::PATTERNS);
    }
}
