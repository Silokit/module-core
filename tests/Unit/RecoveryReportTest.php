<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Recovery\RecoveryReport;

/** Contract rule recovery.order: no operation is enabled while a required check is not passed. */
final class RecoveryReportTest extends TestCase
{
    private static function report(): RecoveryReport
    {
        return RecoveryReport::start(Scope::silo(SiloId::of('SILO-MY-FAKA-ZA')), Timestamp::parse('2026-11-30T12:00:00Z'), Timestamp::parse('2026-11-30T11:58:00Z'), false);
    }

    public function testAccessNeedsItsThreeChecksAndMoneyNeedsAllEight(): void
    {
        $r = self::report();
        $at = Timestamp::parse('2026-11-30T12:40:00Z');
        foreach (RecoveryReport::ACCESS_REQUIRES as $i => $check) {
            self::assertFalse($r->canEnable('access'), "before {$check}");
            $r->pass($check);
        }
        $r->enable('access', $at);
        foreach (['payout', 'withdrawal', 'escrow_release', 'refund', 'internal_spend', 'reservation'] as $money) {
            self::assertFalse($r->canEnable($money), $money);
            try {
                $r->enable($money, $at);
                self::fail("{$money} enabled early.");
            } catch (SiloKitException $e) {
                self::assertSame(ErrorCode::RecoveryMode, $e->errorCode);
            }
        }
        foreach (array_diff(RecoveryReport::CHECKS, RecoveryReport::ACCESS_REQUIRES) as $check) {
            $r->pass($check);
        }
        self::assertTrue($r->canEnable('payout'));

        $c = $r->toContract();
        self::assertSame(['2026-11-30T12:40:00Z', 2400, 120], [$c['service_restored_at'], $c['rto_seconds'], $c['rpo_seconds']]);
    }

    public function testAFailedCheckCannotBeOverridden(): void
    {
        $r = self::report();
        $r->fail('deletions_reapplied');
        $this->expectException(\LogicException::class);
        $r->pass('deletions_reapplied');
    }
}
