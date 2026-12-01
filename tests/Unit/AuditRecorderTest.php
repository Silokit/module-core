<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Audit\Redactor;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;

final class AuditRecorderTest extends TestCase
{
    public function testRecordsFormAVerifiableChainPerSilo(): void
    {
        $log = new InMemoryAuditLog();
        $recorder = new AuditRecorder($log, new FixedClock());
        $buyer = Contexts::persona(['buyer']);
        $recorder->record($buyer, 'CREATE', 'order', 'ord_01J00000000000000000000001', AuditResult::Success, after: ['status' => 'created', 'meta' => []]);
        $recorder->record($buyer, 'REFUND', 'escrow', null, AuditResult::Denied, 'no_matching_allow', decision: Effect::Deny, policyVersion: '1.0.0');
        $recorder->record(Contexts::persona(['seller'], 'SILO-OTHER-ZA'), 'SHIP', 'order', null, AuditResult::Success);
        $recorder->record($buyer, 'CONFIRM', 'order', null, AuditResult::Success);

        $faka = $log->records(Scope::silo(SiloId::of('SILO-MY-FAKA-ZA')));
        self::assertSame(['1', '2', '3'], array_column($faka, 'sequence'));
        self::assertTrue(AuditChain::verify($faka, ['sequence' => '3', 'head_hash' => $faka[2]['hash']]));
        self::assertSame(['1'], array_column($log->records(Scope::silo(SiloId::of('SILO-OTHER-ZA'))), 'sequence'));

        $edited = $faka;
        $edited[1]['result'] = 'success';
        self::assertFalse(AuditChain::verify($edited), 'tampering is detected');
        self::assertFalse(AuditChain::verify([$faka[0], $faka[2]]), 'removal is detected');
    }

    public function testNeverLogFieldsAreRedactedAtAnyDepth(): void
    {
        $log = new InMemoryAuditLog();
        (new AuditRecorder($log, new FixedClock()))->record(Contexts::persona(['admin']), 'CONFIGURE', 'payment_provider', null, AuditResult::Success,
            before: ['password' => 'x', 'client_secret' => 'x', 'secret_ref' => 'vault://payfast/key', 'nested' => ['access_token' => 'x', 'card_number' => '4111', 'pin' => '1234']]);
        $before = json_decode($log->streams['silo:SILO-MY-FAKA-ZA'][0], true)['before'];
        self::assertSame(Redactor::REDACTED, $before['password']);
        self::assertSame(Redactor::REDACTED, $before['client_secret']);
        self::assertSame('vault://payfast/key', $before['secret_ref'], 'a vault reference is not a secret');
        self::assertSame(Redactor::REDACTED, $before['nested']['access_token']);
        self::assertSame(Redactor::REDACTED, $before['nested']['card_number']);
        self::assertSame(Redactor::REDACTED, $before['nested']['pin']);
        self::assertStringNotContainsString('4111', $log->streams['silo:SILO-MY-FAKA-ZA'][0]);
    }

    public function testConcurrentWritersRetryAndOutagesFailClosed(): void
    {
        $log = new InMemoryAuditLog();
        $recorder = new AuditRecorder($log, new FixedClock());
        $log->conflictsToInject = 2;
        $recorder->record(Contexts::persona(['buyer']), 'CREATE', 'order', null, AuditResult::Success);
        self::assertSame(['1', '2', '3'], array_column($log->records(Scope::silo(SiloId::of('SILO-MY-FAKA-ZA'))), 'sequence'));

        $log->down = true;
        try {
            $recorder->record(Contexts::persona(['buyer']), 'CREATE', 'order', null, AuditResult::Success);
            self::fail('Outage must surface.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::AuditUnavailable, $e->errorCode);
        }
    }
}
