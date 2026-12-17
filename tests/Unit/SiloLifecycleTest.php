<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Lifecycle\Machines;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Lifecycle\FinancialPosition;
use SiloKit\Core\Lifecycle\Guards;
use SiloKit\Core\Lifecycle\SiloLifecycle;
use SiloKit\Core\Lifecycle\SiloStorage;
use SiloKit\Core\Lifecycle\Tombstone;
use SiloKit\Core\Module\ModuleManifest;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyEngine;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryHubAdmin;

final class SiloLifecycleTest extends TestCase
{
    private const PLATFORM = 'SILO-PLATFORM';
    private const SHOP = 'SILO-SHOP-ZA';

    private InMemoryHubAdmin $hub;
    private InMemoryAuditLog $audit;
    /** @var list<string> */
    private array $storageCalls = [];
    private bool $prepareFails = false;
    private SiloContext $operator;

    protected function setUp(): void
    {
        $this->hub = new InMemoryHubAdmin();
        $this->audit = new InMemoryAuditLog();
        $this->hub->silos[self::SHOP] = new SiloRecord(SiloId::of(self::SHOP), 'active', 'pl-1', 5);
        $this->operator = Contexts::persona(['platform_operator'], self::PLATFORM);
    }

    private function lifecycle(?FinancialPosition $finances = null, array $installed = []): SiloLifecycle
    {
        $policy = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => self::PLATFORM,
            'rules' => [['rule_id' => 'ops', 'effect' => 'ALLOW', 'roles' => ['platform_operator'], 'actions' => ['CREATE', 'SUSPEND', 'REACTIVATE', 'DELETE', 'RESTORE'],
                'resource_types' => ['silo'], 'conditions' => [['attribute' => 'is_platform_silo', 'operator' => 'is_true']]]]]);
        $storage = new class($this) implements SiloStorage {
            public function __construct(private readonly SiloLifecycleTest $t)
            {
            }

            public function prepare(SiloId $siloId, string $placementRef): void
            {
                $this->t->storageCall("prepare:{$siloId}@{$placementRef}");
            }

            public function apply(Tombstone $tombstone, string $placementRef): void
            {
                $this->t->storageCall("apply:{$tombstone->instruction}:{$tombstone->siloId}@{$placementRef}");
            }
        };

        return new SiloLifecycle($this->hub, $this->hub->registry(), $storage,
            new Authorizer(new PolicyEngine($policy), new AuditRecorder($this->audit, new FixedClock())),
            new Registry($installed, '0.1.0', '0.2.0', moneyEnabled: $installed !== []), new FixedClock(), $finances);
    }

    public function storageCall(string $call): void
    {
        if ($this->prepareFails && str_starts_with($call, 'prepare:')) {
            throw new \RuntimeException('database unreachable');
        }
        $this->storageCalls[] = $call;
    }

    private function siloStatus(string $silo = self::SHOP): string
    {
        return $this->hub->silos[$silo]->status;
    }

    private function expectCode(ErrorCode $code, callable $fn): SiloKitException
    {
        try {
            $fn();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());

            return $e;
        }
    }

    public function testSuspendAndReactivateAreJournalledAndSequenced(): void
    {
        $l = $this->lifecycle();
        $entry = $l->suspend($this->operator, SiloId::of(self::SHOP), 'chargeback investigation');
        self::assertSame('suspended', $this->siloStatus());
        $change = end($this->hub->changes);
        self::assertTrue($change->controlEntryId->equals($entry));
        self::assertSame(['SiloSuspended', 6, $entry->value], [$change->events[0]->type, $change->events[0]->aggregateSequence, $change->events[0]->data['control_entry_id']]);

        $l->reactivate($this->operator, SiloId::of(self::SHOP), 'investigation closed');
        self::assertSame('active', $this->siloStatus());
        self::assertSame(7, end($this->hub->changes)->events[0]->aggregateSequence);

        $hub = $this->hub->hubAudit->records(\SiloKit\Contracts\Idempotency\Scope::hub());
        self::assertSame(['SUSPEND', 'REACTIVATE'], array_column($hub, 'action'));
        self::assertSame([self::SHOP, self::SHOP], array_column($hub, 'silo_id'), 'about the target Silo');
        self::assertSame(self::PLATFORM, $hub[0]['actor']->silo_id, 'done by an operator in the platform Silo');
        self::assertSame($entry->value, $hub[0]['after']->control_entry_id);
        self::assertTrue(\SiloKit\Contracts\Audit\AuditChain::verify($hub));

        $this->expectCode(ErrorCode::InvalidTransition, fn () => $l->reactivate($this->operator, SiloId::of(self::SHOP), 'again'));
        self::assertCount(2, $this->hub->hubAudit->records(\SiloKit\Contracts\Idempotency\Scope::hub()), 'refused changes leave no Hub record');
        $this->expectCode(ErrorCode::ValidationFailed, fn () => $l->suspend($this->operator, SiloId::of(self::SHOP), '  '));
    }

    public function testOnlyAuthorizedPlatformOperatorsActAndEveryAttemptIsAudited(): void
    {
        $l = $this->lifecycle();
        $shopOwner = Contexts::persona(['owner'], self::SHOP);
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $l->suspend($shopOwner, SiloId::of(self::SHOP), 'nope'));
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $l->suspend(Contexts::persona(['buyer'], self::PLATFORM), SiloId::of(self::SHOP), 'nope'));
        self::assertSame('active', $this->siloStatus());

        $l->suspend($this->operator, SiloId::of(self::SHOP), 'ok');
        // Each attempt is audited in the acting persona's own Silo: the platform buyer's denial and the
        // operator's success in the platform stream, the shop owner's denial in the shop's stream.
        self::assertSame(['SUSPEND:denied', 'SUSPEND:success'], array_map(static fn (array $r) => "{$r['action']}:{$r['result']}",
            $this->audit->records(\SiloKit\Contracts\Idempotency\Scope::silo(SiloId::of(self::PLATFORM)))));
        self::assertSame(['SUSPEND:denied'], array_map(static fn (array $r) => "{$r['action']}:{$r['result']}",
            $this->audit->records(\SiloKit\Contracts\Idempotency\Scope::silo(SiloId::of(self::SHOP)))));
    }

    public function testDeletionRequiresEveryPrecondition(): void
    {
        $shop = SiloId::of(self::SHOP);
        $this->hub->legalHolds[self::SHOP] = true;
        $e = $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->lifecycle()->orderDeletion($this->operator, $shop, 'closing', 'plan-za-7y'));
        self::assertStringContainsString('no_legal_holds', $e->getMessage());
        unset($this->hub->legalHolds[self::SHOP]);

        $owes = new class implements FinancialPosition {
            public function hasUnsettledFunds(SiloId $siloId): bool
            {
                return true;
            }

            public function hasOpenDisputes(SiloId $siloId): bool
            {
                return false;
            }
        };
        $e = $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->lifecycle($owes)->orderDeletion($this->operator, $shop, 'closing', 'plan-za-7y'));
        self::assertStringContainsString('no_unsettled_funds', $e->getMessage());

        $money = ModuleManifest::fromContract(['name' => 'ecommerce', 'version' => '1.0.0', 'class' => 'mandatory_when_money_enabled',
            'contracts_version' => '^0.2', 'core_constraint' => '^0.1', 'dependencies' => [],
            'capabilities' => [['id' => 'ecommerce.orders', 'extension_contract' => 'X', 'extension_contract_version' => '1.0.0']],
            'permissions' => ['database' => 'via_core_repositories', 'network_hosts' => [], 'secrets' => [], 'actions' => []],
            'events' => ['publishes' => [], 'subscribes' => []], 'owner' => 'core', 'isolation' => 'in_process_trusted']);
        $this->expectCode(ErrorCode::FinancialEnforcementUnavailable,
            fn () => $this->lifecycle(null, [['manifest' => $money]])->orderDeletion($this->operator, $shop, 'closing', 'plan-za-7y'));

        $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->lifecycle()->orderDeletion($this->operator, $shop, 'closing', ' '));
        self::assertSame('active', $this->siloStatus());
        self::assertSame([], $this->hub->tombstones);
    }

    public function testDeletionTombstonesFirstThenErasesAndRestoreReappliesIt(): void
    {
        $l = $this->lifecycle();
        $shop = SiloId::of(self::SHOP);
        $tombstone = $l->orderDeletion($this->operator, $shop, 'owner closed the shop', 'plan-za-7y');
        self::assertSame('deleting', $this->siloStatus(), 'out of service at once');
        self::assertSame([$tombstone->tombstoneId->value], array_keys($this->hub->tombstones));
        self::assertSame('SiloDeletionOrdered', end($this->hub->changes)->events[0]->type);
        self::assertSame([], $this->storageCalls, 'nothing erased before the tombstone is durable');

        $l->applyDeletion($this->operator, $shop);
        self::assertSame('deleted', $this->siloStatus());
        self::assertSame(['apply:erase:' . self::SHOP . '@pl-1'], $this->storageCalls);
        $hub = $this->hub->hubAudit->records(\SiloKit\Contracts\Idempotency\Scope::hub());
        self::assertSame(['DELETE', 'DELETE'], array_column($hub, 'action'));
        self::assertSame($tombstone->tombstoneId->value, $hub[0]['after']->tombstone_id, 'minimal deletion record stays in Hub audit');
        self::assertNotNull($this->hub->tombstones($shop)[0]->appliedAt);

        $l->applyDeletion($this->operator, $shop); // repeat: no-op
        self::assertCount(1, $this->storageCalls);

        // A backup restored later must not bring the data back.
        self::assertSame(1, $l->reapplyAfterRestore($this->operator, $shop));
        self::assertSame(2, \count($this->storageCalls));
        $this->expectCode(ErrorCode::InvalidTransition, fn () => $l->suspend($this->operator, $shop, 'too late'));
    }

    /** D68: PERSON erasure tombstones go to the erasers, never to Silo storage; a restore without erasers fails closed. */
    public function testPersonTombstonesNeedTheErasersAfterARestoreUnlessTheSiloIsErased(): void
    {
        $l = $this->lifecycle();
        $shop = SiloId::of(self::SHOP);
        $person = new Tombstone(Id::generate(IdType::Tombstone), $shop, 'person_data', (string) Id::generate(IdType::Person), 'erase', 'plan',
            new \DateTimeImmutable(), null, 'aud_x');
        $this->hub->tombstones[$person->tombstoneId->value] = $person;
        $this->expectCode(ErrorCode::ErasureUnavailable, fn () => $l->reapplyAfterRestore($this->operator, $shop));
        self::assertSame([], $this->storageCalls, 'Silo storage never handles a PERSON\'s tombstone');

        // Deleting the whole Silo takes the PERSON's data too: the PERSON tombstone is marked applied, no eraser needed.
        $l->orderDeletion($this->operator, $shop, 'owner closed the shop', 'plan-za-7y');
        $l->applyDeletion($this->operator, $shop);
        self::assertSame(['apply:erase:' . self::SHOP . '@pl-1'], $this->storageCalls);
        self::assertNotNull($this->hub->tombstones[$person->tombstoneId->value]->appliedAt);
        self::assertSame(1, $l->reapplyAfterRestore($this->operator, $shop), 'only the Silo-wide erase is re-applied');
    }

    public function testProvisioningIsARecordedWorkflowThatNeverFailsSilently(): void
    {
        $l = $this->lifecycle();
        $l->provision($this->operator, SiloId::of('SILO-NEW-ZA'), 'ZA', 'Africa/Johannesburg', Id::generate(IdType::Person), 'pl-2');
        self::assertSame('active', $this->siloStatus('SILO-NEW-ZA'));
        self::assertSame(['prepare:SILO-NEW-ZA@pl-2'], $this->storageCalls);
        $wf = array_values($this->hub->workflows)[0];
        self::assertSame(['completed', ['done', 'done', 'done']], [$wf['status'], array_column($wf['steps'], 'status')]);
        self::assertSame(['SiloProvisioned', 2], [end($this->hub->changes)->events[0]->type, end($this->hub->changes)->events[0]->aggregateSequence]);

        $this->prepareFails = true;
        $this->expectCode(ErrorCode::InternalError, fn () => $l->provision($this->operator, SiloId::of('SILO-BROKEN-ZA'), 'ZA', 'Africa/Johannesburg', Id::generate(IdType::Person), 'pl-3'));
        self::assertSame('provisioning_failed', $this->siloStatus('SILO-BROKEN-ZA'));
        $wf = array_values($this->hub->workflows)[1];
        self::assertSame(['needs_attention', ['done', 'failed', 'pending']], [$wf['status'], array_column($wf['steps'], 'status')]);
    }

    public function testConcurrentChangesAreRefusedNotOverwritten(): void
    {
        $l = $this->lifecycle();
        $this->hub->beforeApply = function (): void {
            $this->hub->silos[self::SHOP] = new SiloRecord(SiloId::of(self::SHOP), 'active', 'pl-1', 6); // another operator got there first
        };
        $this->expectCode(ErrorCode::ConcurrencyConflict, fn () => $l->suspend($this->operator, SiloId::of(self::SHOP), 'race'));
        self::assertSame('active', $this->siloStatus());
        self::assertSame([], $this->hub->hubAudit->records(\SiloKit\Contracts\Idempotency\Scope::hub()));
    }

    public function testGuardsMustAllBeCheckedAndPass(): void
    {
        $t = Machines::get('silo')->require('active', 'deleting', 'deletion_authorized');
        $all = array_fill_keys($t->guards, true);
        Guards::enforce($t, $all);
        foreach ($t->guards as $guard) {
            foreach ([array_diff_key($all, [$guard => 1]), [$guard => false] + $all, [$guard => static fn (): bool => false] + $all] as $checks) {
                try {
                    Guards::enforce($t, $checks);
                    self::fail("Passed without {$guard}.");
                } catch (SiloKitException $e) {
                    self::assertStringContainsString($guard, $e->getMessage());
                }
            }
        }
    }
}
