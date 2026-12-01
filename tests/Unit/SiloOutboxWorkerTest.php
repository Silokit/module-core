<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Event\Consumer;
use SiloKit\Contracts\Event\EventTransaction;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Event\OutboxStore;
use SiloKit\Core\Event\SiloOutboxWorker;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Silo\Resolver;
use SiloKit\Core\Silo\ServicePrincipalGrant;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\HubDoubles;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryEventTransaction;
use SiloKit\Core\Tests\Doubles\InMemoryOutboxStore;
use SiloKit\Core\Tests\Doubles\InMemoryPolicyStore;

/** Spec 3.4 and 14.4: service principals cannot act outside their scope. */
final class SiloOutboxWorkerTest extends TestCase
{
    private const SHOP = 'SILO-SHOP-ZA';

    private HubDoubles $hub;
    private InMemoryPolicyStore $policies;
    private InMemoryAuditLog $audit;
    private InMemoryOutboxStore $store;
    private InMemoryEventTransaction $tx;
    private Id $worker;
    /** @var list<string> */
    private array $consumed = [];

    protected function setUp(): void
    {
        $this->hub = new HubDoubles();
        foreach ([self::SHOP, 'SILO-OTHER-ZA'] as $silo) {
            $this->hub->silos[$silo] = new SiloRecord(SiloId::of($silo), 'active', "pl-{$silo}");
            $this->hub->placements["pl-{$silo}"] = 'conn';
        }
        $this->worker = Id::generate(IdType::ServicePrincipal);
        $this->grant('active', self::SHOP);
        $this->policies = new InMemoryPolicyStore();
        $this->allowPublish(true);
        $this->audit = new InMemoryAuditLog();
        $this->store = new InMemoryOutboxStore();
        $this->tx = new InMemoryEventTransaction();
        $this->store->add('evt_1', ['event_id' => 'evt_1', 'event_type' => 'OrderCreated', 'scope' => ['type' => 'silo', 'silo_id' => self::SHOP]]);
    }

    private function grant(string $status, ?string $silo): void
    {
        $this->hub->servicePrincipals[$this->worker->value] = new ServicePrincipalGrant($status, $silo === null ? null : SiloId::of($silo), ['PUBLISH'], null);
    }

    private function allowPublish(bool $allow): void
    {
        $this->policies->active[self::SHOP] = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0',
            'silo_id' => self::SHOP, 'rules' => $allow
                ? [['rule_id' => 'worker', 'effect' => 'ALLOW', 'service_principal_ids' => [$this->worker->value], 'actions' => ['PUBLISH'], 'resource_types' => ['outbox']]]
                : []]);
    }

    private function work(string $silo = self::SHOP): array
    {
        $worker = new SiloOutboxWorker(
            new Resolver($this->hub->membershipDirectory(), $this->hub->servicePrincipalDirectory(), $this->hub->siloRegistry(), $this->hub->placementMap(), new FixedClock()),
            new Authorizer(new StoredPolicy($this->policies), new AuditRecorder($this->audit, new FixedClock())),
            [self::SHOP => $this->worker->value, 'SILO-OTHER-ZA' => $this->worker->value],
            fn (SiloContext $c): OutboxStore => $this->store,
            fn (SiloContext $c): EventTransaction => $this->tx,
        );
        $consumer = new class($this) implements Consumer {
            public function __construct(private readonly SiloOutboxWorkerTest $t)
            {
            }

            public function name(): string
            {
                return 'notifier';
            }

            public function subscribesTo(): array
            {
                return ['OrderCreated'];
            }

            public function handle(array $envelope, EventTransaction $tx): void
            {
                $tx->run('notifier', $envelope['event_id'], fn () => $this->t->consumed($envelope['event_id']));
            }
        };

        return $worker->run(SiloId::of($silo), [$consumer]);
    }

    public function consumed(string $id): void
    {
        $this->consumed[] = $id;
    }

    private function refused(ErrorCode $code, ?callable $arrange = null, string $silo = self::SHOP): void
    {
        $arrange && $arrange();
        try {
            $this->work($silo);
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());
        }
        self::assertSame('pending', $this->store->messages['evt_1']['status'], 'nothing published');
        self::assertSame([], $this->consumed);
    }

    public function testTheSilosOwnWorkerPublishesItsEvents(): void
    {
        self::assertSame(['published' => 1, 'retried' => 0, 'dead_lettered' => 0], $this->work());
        self::assertSame(['evt_1'], $this->consumed);
    }

    public function testAWorkerScopedToAnotherSiloCannotPublishHere(): void
    {
        $this->refused(ErrorCode::SiloAccessDenied, fn () => $this->grant('active', 'SILO-OTHER-ZA'));
    }

    public function testRunningForAnotherSiloResolvesThatSiloAndIsRefused(): void
    {
        // The worker principal is scoped to the shop; asked to relay another Silo, it must be refused
        // there rather than quietly relaying the shop's outbox.
        $this->refused(ErrorCode::SiloAccessDenied, null, 'SILO-OTHER-ZA');
    }

    public function testHubScopedOrRevokedPrincipalsAreRefused(): void
    {
        $this->refused(ErrorCode::SiloAccessDenied, fn () => $this->grant('active', null));
        $this->refused(ErrorCode::Unauthenticated, fn () => $this->grant('revoked', self::SHOP));
    }

    public function testWithoutPublishPermissionNothingIsPublishedAndTheDenialIsAudited(): void
    {
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->allowPublish(false));
        $records = $this->audit->records(Scope::silo(SiloId::of(self::SHOP)));
        self::assertSame(['PUBLISH:denied'], array_map(static fn (array $r): string => "{$r['action']}:{$r['result']}", $records));
        self::assertSame($this->worker->value, $records[0]['actor']->service_principal_id);
    }

    public function testUnconfiguredSilosAndForeignEventsAreRefused(): void
    {
        unset($this->hub->silos['SILO-OTHER-ZA']);
        try {
            $this->work('SILO-NONE-ZA');
            self::fail('Ran without a configured worker.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $this->store->messages['evt_1']['event']['scope']['silo_id'] = 'SILO-OTHER-ZA';
        self::assertSame(['published' => 0, 'retried' => 1, 'dead_lettered' => 0], $this->work());
        self::assertSame([], $this->consumed, "another Silo's event is never processed here");
    }
}
