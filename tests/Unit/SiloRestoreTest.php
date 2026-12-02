<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Audit\Checkpointer;
use SiloKit\Core\Audit\CheckpointVerifier;
use SiloKit\Core\Lifecycle\SiloLifecycle;
use SiloKit\Core\Lifecycle\SiloStorage;
use SiloKit\Core\Lifecycle\Tombstone;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyEngine;
use SiloKit\Contracts\Recovery\FinancialRecovery;
use SiloKit\Core\Recovery\RecoveryReport;
use SiloKit\Core\Recovery\ReportRecoveryPause;
use SiloKit\Core\Recovery\RecoveryReports;
use SiloKit\Core\Recovery\RecoveryStorage;
use SiloKit\Core\Recovery\Restorer;
use SiloKit\Core\Recovery\RestoreResult;
use SiloKit\Core\Recovery\SiloRestore;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryCheckpointStore;
use SiloKit\Core\Tests\Doubles\InMemoryHubAdmin;
use SiloKit\Core\Tests\Doubles\TestSigningKeys;

/** Spec 12.2.2 and 14.4: restore re-applies deletions and money stays off until reconciled. */
final class SiloRestoreTest extends TestCase implements Restorer, RecoveryStorage, RecoveryReports, SiloStorage
{
    private const SHOP = 'SILO-SHOP-ZA';

    private InMemoryHubAdmin $hub;
    private InMemoryAuditLog $siloAudit;
    private InMemoryCheckpointStore $checkpoints;
    private TestSigningKeys $keys;
    private SiloContext $operator;
    /** @var list<string> */
    private array $calls = [];
    /** @var list<array<string, mixed>> */
    public array $saved = [];
    private bool $restoreFails = false;
    private bool $singlePrimary = true;
    private ?int $restoredAuditRecords = null;
    private ?string $statusDuringRestore = null;

    protected function setUp(): void
    {
        $this->hub = new InMemoryHubAdmin();
        $this->hub->silos[self::SHOP] = new SiloRecord(SiloId::of(self::SHOP), 'active', 'pl-1', 1);
        $this->siloAudit = new InMemoryAuditLog();
        $this->checkpoints = new InMemoryCheckpointStore();
        $this->keys = new TestSigningKeys();
        $this->operator = Contexts::persona(['platform_operator'], 'SILO-PLATFORM');
        $recorder = new AuditRecorder($this->siloAudit, new FixedClock());
        foreach (['CREATE', 'PAY', 'CONFIRM'] as $a) {
            $recorder->record(Contexts::persona(['buyer'], self::SHOP), $a, 'order', null, AuditResult::Success);
        }
        (new Checkpointer($this->keys, $this->checkpoints, new FixedClock(), 'vault://audit/k'))->checkpoint(Scope::silo(SiloId::of(self::SHOP)), $this->siloAudit);
    }

    private function runRestore(?FinancialRecovery $finances = null, ?SiloContext $operator = null): RecoveryReport
    {
        return $this->restorer($finances)
            ->run($operator ?? $this->operator, SiloId::of(self::SHOP), Timestamp::parse('2026-12-01T10:00:00Z'), Timestamp::parse('2026-12-01T09:59:00Z'), 'disk failure');
    }

    private function restorer(?FinancialRecovery $finances = null): SiloRestore
    {
        $policy = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => 'SILO-PLATFORM',
            'rules' => [['rule_id' => 'ops', 'effect' => 'ALLOW', 'roles' => ['platform_operator'], 'actions' => ['RESTORE', 'DELETE'], 'resource_types' => ['silo']]]]);
        $authorizer = new Authorizer(new PolicyEngine($policy), new AuditRecorder(new InMemoryAuditLog(), new FixedClock()));
        $lifecycle = new SiloLifecycle($this->hub, $this->hub->registry(), $this, $authorizer, new Registry([], '0.1.0', '0.2.0'), new FixedClock());

        return new SiloRestore($lifecycle, $this->hub->registry(), $this->hub, $this, $this, $this->checkpoints, new CheckpointVerifier($this->keys),
            $this, new FixedClock(new \DateTimeImmutable('2026-12-01T10:40:00Z')), false, $finances);
    }

    // --- ports implemented by the test ---
    public function restore(SiloId $siloId, string $placementRef, Timestamp $pointInTime): RestoreResult
    {
        $this->statusDuringRestore = $this->hub->silos[self::SHOP]->status;
        $this->calls[] = 'restore';
        if ($this->restoreFails) {
            throw new \RuntimeException('base backup corrupt');
        }

        return new RestoreResult(Timestamp::parse('2026-12-01T09:59:00Z'), $this->singlePrimary);
    }

    public function reconcileIdempotency(SiloId $siloId, string $placementRef): int
    {
        $this->calls[] = 'idempotency';

        return 2;
    }

    public function reconcileOutbox(SiloId $siloId, string $placementRef): int
    {
        $this->calls[] = 'outbox';

        return 1;
    }

    public function auditStream(SiloId $siloId, string $placementRef): array
    {
        $records = $this->siloAudit->records(Scope::silo($siloId));

        return $this->restoredAuditRecords === null ? $records : \array_slice($records, 0, $this->restoredAuditRecords);
    }

    public function save(array $report): void
    {
        $this->saved[] = $report;
    }

    public bool $reportsDown = false;

    public function latest(SiloId $siloId): ?array
    {
        if ($this->reportsDown) {
            throw new \RuntimeException('hub unreachable');
        }
        $mine = array_values(array_filter($this->saved, static fn (array $r): bool => ($r['scope']['silo_id'] ?? null) === $siloId->value));

        return $mine === [] ? null : $mine[\count($mine) - 1];
    }

    public function prepare(SiloId $siloId, string $placementRef): void
    {
    }

    public function apply(Tombstone $tombstone, string $placementRef): void
    {
        $this->calls[] = 'erase';
    }

    private function workflow(): string
    {
        return end($this->hub->workflows)['status'];
    }

    // --- tests ---
    public function testRestoreClosesReconcilesAndReopensWithMoneyStillOff(): void
    {
        $report = $this->runRestore();
        self::assertSame('migrating', $this->statusDuringRestore, 'closed while restoring');
        self::assertSame('active', $this->hub->silos[self::SHOP]->status, 'reopened');
        self::assertSame(['restore', 'idempotency', 'outbox'], $this->calls);
        self::assertTrue($report->isEnabled('access'));
        foreach (['payout', 'escrow_release', 'refund', 'internal_spend'] as $money) {
            self::assertFalse($report->isEnabled($money), "{$money} must wait for financial checks");
        }
        self::assertSame('pending', $report->check('ledger_reconciliation'), 'never faked as passed');
        self::assertSame($report->toContract(), end($this->saved));
        self::assertSame('completed', $this->workflow());
    }

    public function testAuditHistoryLostByTheRestoreKeepsTheSiloClosed(): void
    {
        $this->restoredAuditRecords = 2; // backup older than the last signed checkpoint
        $report = $this->runRestore();
        self::assertSame('failed', $report->check('hub_silo_consistency'));
        self::assertFalse($report->isEnabled('access'));
        self::assertSame('migrating', $this->hub->silos[self::SHOP]->status);
        self::assertSame('needs_attention', $this->workflow());
    }

    public function testNoSingleWritablePrimaryMeansNoReopen(): void
    {
        $this->singlePrimary = false;
        self::assertFalse($this->runRestore()->isEnabled('access'));
        self::assertSame('migrating', $this->hub->silos[self::SHOP]->status);
    }

    public function testAFailedRestoreLeavesTheSiloClosedAndFlagged(): void
    {
        $this->restoreFails = true;
        try {
            $this->runRestore();
            self::fail('Restore failure must surface.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::RecoveryMode, $e->errorCode);
        }
        self::assertSame(['migrating', 'needs_attention'], [$this->hub->silos[self::SHOP]->status, $this->workflow()]);
    }

    public function testDeletionsAreReappliedDuringRestore(): void
    {
        $this->hub->tombstones['tmb_x'] = new Tombstone(Id::generate(IdType::Tombstone), SiloId::of(self::SHOP), 'record_set', 'buyer-7', 'erase', 'plan', new \DateTimeImmutable(), new \DateTimeImmutable(), 'aud_x');
        $report = $this->runRestore();
        self::assertContains('erase', $this->calls);
        self::assertSame('passed', $report->check('deletions_reapplied'));
    }

    public function testASuspendedSiloStaysSuspended(): void
    {
        $this->hub->silos[self::SHOP] = new SiloRecord(SiloId::of(self::SHOP), 'suspended', 'pl-1', 1);
        $report = $this->runRestore();
        self::assertSame('suspended', $this->hub->silos[self::SHOP]->status);
        self::assertFalse($report->isEnabled('access'));
        self::assertSame('completed', $this->workflow());
    }

    public function testMoneyResumesOnlyWhenEveryFinancialCheckPasses(): void
    {
        $finances = fn (bool $provider) => new class($provider) implements FinancialRecovery {
            public function __construct(private readonly bool $provider)
            {
            }

            public function reconcile(SiloId $siloId): array
            {
                return ['ledger_reconciliation' => true, 'provider_reconciliation' => $this->provider, 'financial_integrity' => true];
            }
        };
        self::assertTrue($this->runRestore($finances(true))->isEnabled('payout'));

        $this->setUp();
        $report = $this->runRestore($finances(false));
        self::assertTrue($report->isEnabled('access'), 'safe services resume earlier');
        self::assertFalse($report->isEnabled('payout'));
        self::assertFalse($report->isEnabled('refund'));
    }

    public function testMoneyResumesLaterInANewReportOnceReconciliationPasses(): void
    {
        $provider = false;
        $finances = new class($provider) implements FinancialRecovery {
            public function __construct(public bool $provider)
            {
            }

            public function reconcile(SiloId $siloId): array
            {
                return ['ledger_reconciliation' => true, 'provider_reconciliation' => $this->provider, 'financial_integrity' => true];
            }
        };
        $first = $this->runRestore($finances);
        $pause = new ReportRecoveryPause($this);
        self::assertSame([false, true, true], [$pause->paused(SiloId::of(self::SHOP), 'access'), $pause->paused(SiloId::of(self::SHOP), 'payout'),
            $pause->paused(SiloId::of(self::SHOP), 'withdrawal')], 'open for business, money paused');

        $finances->provider = true;
        $resumed = $this->restorer($finances)->resumeMoney($this->operator, SiloId::of(self::SHOP));
        self::assertNotSame($first->recoveryId->value, $resumed->recoveryId->value, 'a new report; the failed check is not overridden');
        self::assertSame('failed', $this->saved[\count($this->saved) - 2]['checks']['provider_reconciliation'], 'history kept');
        self::assertSame(['passed', true, true], [$resumed->check('provider_reconciliation'), $resumed->isEnabled('payout'), $resumed->isEnabled('access')]);
        self::assertSame([false, false], [$pause->paused(SiloId::of(self::SHOP), 'payout'), $pause->paused(SiloId::of(self::SHOP), 'escrow_release')]);
        self::assertSame($first->toContract()['service_restored_at'], $resumed->toContract()['service_restored_at'], 'reopening time carried over');
    }

    public function testResumingNeedsRestoreAuthorityAndARestoreAndThePauseFailsClosed(): void
    {
        $pause = new ReportRecoveryPause($this);
        self::assertFalse($pause->paused(SiloId::of(self::SHOP), 'payout'), 'never restored: not paused');
        self::assertTrue($pause->paused(SiloId::of(self::SHOP), 'teleport'), 'an unknown operation is paused even before any restore');
        foreach ([fn () => $this->restorer()->resumeMoney($this->operator, SiloId::of(self::SHOP))] as $noRestore) {
            try {
                $noRestore();
                self::fail('Resumed without a restore.');
            } catch (SiloKitException $e) {
                self::assertSame(ErrorCode::InvalidTransition, $e->errorCode);
            }
        }
        $this->singlePrimary = false;
        $this->runRestore(); // the Silo stays closed: no single writable primary confirmed
        try {
            $this->restorer()->resumeMoney($this->operator, SiloId::of(self::SHOP));
            self::fail('Resumed money in a Silo that never reopened.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::RecoveryMode, $e->errorCode);
        }
        $this->setUp();
        $this->singlePrimary = true;
        $this->runRestore();
        try {
            $this->restorer()->resumeMoney(Contexts::persona(['owner'], self::SHOP), SiloId::of(self::SHOP));
            self::fail('A shop owner resumed money.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::PolicyDenied, $e->errorCode);
        }
        self::assertTrue($this->restorer()->resumeMoney($this->operator, SiloId::of(self::SHOP))->isEnabled('access'));
        self::assertTrue($pause->paused(SiloId::of(self::SHOP), 'payout'), 'no financial module: money stays off');
        self::assertTrue($pause->paused(SiloId::of(self::SHOP), 'teleport'), 'unknown operation');
        $this->reportsDown = true;
        self::assertTrue($pause->paused(SiloId::of(self::SHOP), 'access'), 'cannot tell: paused');
    }

    public function testOnlyAuthorizedOperatorsRestoreAndDeletedSilosCant(): void
    {
        try {
            $this->runRestore(null, Contexts::persona(['owner'], self::SHOP));
            self::fail('Shop owner restored.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::PolicyDenied, $e->errorCode);
        }
        self::assertSame('active', $this->hub->silos[self::SHOP]->status);

        $this->hub->silos[self::SHOP] = new SiloRecord(SiloId::of(self::SHOP), 'deleted', 'pl-1', 9);
        try {
            $this->runRestore();
            self::fail('Restored a deleted Silo.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::InvalidTransition, $e->errorCode);
        }
    }
}
