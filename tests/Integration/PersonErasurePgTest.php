<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Communications\Recipient;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Context\SiloResolver;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Identity\AuthRef;
use SiloKit\Contracts\Identity\ErasureAddresses;
use SiloKit\Contracts\Identity\ErasureReport;
use SiloKit\Contracts\Identity\ErasureSubject;
use SiloKit\Contracts\Identity\PersonEraser;
use SiloKit\Contracts\Identity\PersonFinancialPosition;
use SiloKit\Contracts\Identity\ProvidesPersonErasers;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Identity\PersonErasures;
use SiloKit\Core\Module\ModuleManifest;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Postgres\PgHubWork;
use SiloKit\Core\Postgres\PgPersonDirectory;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryPolicyStore;

/**
 * Erasing a PERSON (D68; rule identity.erasure) in the Hub and Silo databases as the application role: the
 * refusals and guards, the order (tombstones, PERSONAs revoked, PERSON erased), applying the erasers per scope,
 * a failing eraser retried, the overdue signal, and re-application after a restore.
 */
final class PersonErasurePgTest extends PgTestCase implements SiloResolver, SecuritySignals
{
    private const A = 'SILO-ERA-A';
    private const B = 'SILO-ERA-B';

    private static Id $integration;
    private FixedClock $clock;
    private InMemoryPolicyStore $policies;
    private \PDO $hub;
    private ?SiloContext $next = null;
    /** @var list<array{0: string, 1: ?string, 2: array<string, mixed>}> */
    private array $signals = [];
    /** @var array<string, mixed> what the fake shop module's position answers, per Silo */
    public array $funds = [];
    public array $disputes = [];
    public bool $failing = false;
    /** @var list<array{silo: ?string, personas: list<string>}> */
    public array $erased = [];
    /** @var list<list<string>> the addresses each Silo eraser was given (D68, phones erased last) */
    public array $addressed = [];
    /** @var list<string> PERSONs the fake auth module's final Hub step ran for */
    public array $finals = [];
    public bool $finalFailing = false;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$integration = Id::generate(IdType::ServicePrincipal);
        $hub = self::appConnections()->get('hub');
        foreach ([self::A, self::B] as $silo) {
            $hub->prepare("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES (:s, 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'main')")
                ->execute(['s' => $silo]);
        }
        $root = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        $root->exec('GRANT DELETE ON silokit_auth_refs TO ' . self::$appRole); // the Hub eraser deletes sign-in references
    }

    public function resolve(AuthenticatedRequest $request, bool $requireLiveMembership = false): SiloContext
    {
        return $this->next ?? throw new \LogicException('No context arranged.');
    }

    public function observe(string $type, ?SiloId $siloId, array $attributes, ?Money $amount = null): SignalDecision
    {
        $this->signals[] = [$type, $siloId?->value, $attributes];

        return SignalDecision::Allow;
    }

    protected function setUp(): void
    {
        $this->clock = new FixedClock(new \DateTimeImmutable('2026-12-17T10:00:00Z'));
        $this->policies = new InMemoryPolicyStore();
        foreach ([self::A, self::B] as $silo) {
            $this->policies->active[$silo] = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => $silo, 'rules' => [
                ['rule_id' => 'integration', 'effect' => 'ALLOW', 'service_principal_ids' => [self::$integration->value],
                    'actions' => ['READ', 'CREATE', 'UPDATE', 'ERASE', 'HOLD', 'RELEASE_HOLD'], 'resource_types' => ['person', 'persona']],
            ]]);
        }
        $this->hub = self::appConnections()->get('hub');
        [$this->funds, $this->disputes, $this->failing, $this->erased, $this->signals] = [[], [], false, [], []];
        $this->next = $this->service(self::A);
    }

    protected function tearDown(): void
    {
        // The Hub is shared by this class's tests: leave no tombstone pending for the next one.
        $this->failing = false;
        $this->finalFailing = false;
        if (isset($this->erasures)) {
            $this->erasures->apply($this->service(self::A));
        }
    }

    private function directory(?Registry $modules = null): PgPersonDirectory
    {
        $connections = self::appConnections();
        $hub = static fn (): \PDO => $connections->get('hub');
        $contextIn = static fn (SiloContext $from, SiloId $to): SiloContext => new SiloContext($to, $from->principal, $from->requestId, $from->correlationId,
            $from->security, [], 'silo_main', $from->membershipVerifiedAt);
        $erasures = new PersonErasures($modules ?? $this->modules(), $contextIn, new PgSiloWork(self::tx($connections), $this->clock),
            new PgHubWork($hub, $this->clock), $this->clock, $this);
        $this->erasures = $erasures;

        return new PgPersonDirectory($hub, $this, new Authorizer(new StoredPolicy($this->policies), new AuditRecorder(new InMemoryAuditLog(), $this->clock)),
            $this->clock, $erasures);
    }

    private PersonErasures $erasures;

    /** A money module ("shop") that keeps personal data, with a Silo eraser and a financial position, as this test arranges. */
    private function modules(bool $eraser = true, bool $position = true, bool $shopPersonalData = true): Registry
    {
        $test = $this;
        $shop = new class($test, $eraser, $position) implements Extension, ProvidesPersonErasers, PersonFinancialPosition {
            public function __construct(private readonly PersonErasurePgTest $test, private readonly bool $eraser, private readonly bool $position)
            {
            }

            public static function name(): string
            {
                return 'shop';
            }

            public function personErasers(): array
            {
                $test = $this->test;

                return !$this->eraser ? [] : [new class($test) implements PersonEraser {
                    public function __construct(private readonly PersonErasurePgTest $test)
                    {
                    }

                    public function name(): string
                    {
                        return 'module:shop';
                    }

                    public function scope(): string
                    {
                        return self::SILO;
                    }

                    public function erase(WorkTransaction $tx, ErasureSubject $subject): ErasureReport
                    {
                        if ($this->test->failing) {
                            throw new \RuntimeException('the shop is down');
                        }
                        $this->test->erased[] = ['silo' => $subject->siloId?->value, 'personas' => $subject->personaValues()];
                        $this->test->addressed[] = array_map(static fn ($r): string => $r->channel . ':' . $r->value(), $subject->addresses);

                        return (new ErasureReport('module:shop'))->erased('order_contact', \count($subject->personaIds));
                    }
                }];
            }

            public function hasUnsettledFundsFor(SiloContext $silo, array $personaIds): bool
            {
                return $this->position ? (bool) ($this->test->funds[$silo->siloId->value] ?? false) : false;
            }

            public function hasOpenDisputesFor(SiloContext $silo, array $personaIds): bool
            {
                return (bool) ($this->test->disputes[$silo->siloId->value] ?? false);
            }
        };
        $plain = new class implements Extension {
            public static function name(): string
            {
                return 'shop';
            }
        };
        $manifest = static fn (string $name, string $class, bool $personal): ModuleManifest => ModuleManifest::fromContract([
            'name' => $name, 'version' => '1.0.0', 'class' => $class, 'contracts_version' => '^0.2', 'core_constraint' => '^0.1', 'dependencies' => [],
            'capabilities' => [['id' => "{$name}.main", 'extension_contract' => 'X', 'extension_contract_version' => '1.0.0']],
            'permissions' => ['database' => 'none', 'network_hosts' => [], 'secrets' => [], 'actions' => []],
            'events' => ['publishes' => [], 'subscribes' => []], 'owner' => 'test', 'isolation' => 'in_process_trusted', 'personal_data' => $personal,
        ]);

        $erasersOnly = new class($shop) implements Extension, ProvidesPersonErasers {
            public function __construct(private readonly ProvidesPersonErasers $shop)
            {
            }

            public static function name(): string
            {
                return 'shop';
            }

            public function personErasers(): array
            {
                return $this->shop->personErasers();
            }
        };
        $extension = $position ? $shop : ($eraser ? $erasersOnly : $plain);
        // module-auth as Core sees it: the PERSON's addresses, and a final Hub step that erases them.
        $auth = new class($test) implements Extension, ProvidesPersonErasers, ErasureAddresses {
            public function __construct(private readonly PersonErasurePgTest $test)
            {
            }

            public static function name(): string
            {
                return 'auth';
            }

            public function erasureAddresses(SiloContext $operator, Id $personId): array
            {
                return \in_array($personId->value, $this->test->finals, true) ? []
                    : [Recipient::of('sms', '+27821234511'), Recipient::of('whatsapp', '+27821234511')];
            }

            public function personErasers(): array
            {
                return [new class($this->test) implements PersonEraser {
                    public function __construct(private readonly PersonErasurePgTest $test)
                    {
                    }

                    public function name(): string
                    {
                        return 'module:auth';
                    }

                    public function scope(): string
                    {
                        return self::HUB_FINAL;
                    }

                    public function erase(WorkTransaction $tx, ErasureSubject $subject): ErasureReport
                    {
                        if ($this->test->finalFailing) {
                            throw new \RuntimeException('auth is down');
                        }
                        $this->test->finals[] = $subject->personId->value;

                        return (new ErasureReport('module:auth'))->erased('phone_binding', 1);
                    }
                }];
            }
        };

        return new Registry([['manifest' => $manifest('shop', 'mandatory_when_money_enabled', $shopPersonalData), 'extension' => $extension],
            ['manifest' => $manifest('auth', 'optional', true), 'extension' => $auth]], '0.1.0', '0.2.0');
    }

    /** A signed-in PERSON with a name, a locale, a sign-in reference and PERSONAs in A (active) and B (revoked). @return array{0: string, 1: list<string>} */
    private function person(PgPersonDirectory $dir): array
    {
        $ref = AuthRef::application('shop', 'm-' . bin2hex(random_bytes(4)));
        $person = $dir->create($this->request(), 'Thandi Nkosi', $ref, IdempotencyKey::of('c-' . bin2hex(random_bytes(8))));
        $id = Id::of(IdType::Person, $person['person_id']);
        $dir->setPreferredLocale($this->request(), $id, 'zu-ZA', IdempotencyKey::of('l-' . bin2hex(random_bytes(8))));
        $a = $dir->createPersona($this->request(), $id, 'buyer', ['nickname' => 'Thandi'], IdempotencyKey::of('p-' . bin2hex(random_bytes(8))))['persona_id'];
        $this->next = $this->service(self::B);
        $b = $dir->createPersona($this->request(), $id, 'vendor', [], IdempotencyKey::of('p-' . bin2hex(random_bytes(8))))['persona_id'];
        $this->hub->prepare("UPDATE silokit_personas SET status = 'revoked' WHERE persona_id = :p")->execute(['p' => $b]);
        $this->next = $this->service(self::A);

        return [$person['person_id'], [$a, $b]];
    }

    private function order(PgPersonDirectory $dir, string $personId, string $plan = 'za-popia-2026', ?string $key = null): array
    {
        return $dir->orderErasure($this->request(), Id::of(IdType::Person, $personId), $plan, 'the person asked', IdempotencyKey::of($key ?? 'e-' . bin2hex(random_bytes(8))));
    }

    public function testWhatRefusesAnErasureBeforeAnythingIsWritten(): void
    {
        [$personId] = $this->person($this->directory());
        $this->expectCode(ErrorCode::ErasureUnavailable, fn () => $this->order($this->directory($this->modules(eraser: false, position: false)), $personId));
        $this->expectCode(ErrorCode::FinancialEnforcementUnavailable, fn () => $this->order($this->directory($this->modules(position: false)), $personId));
        // Without personal data the module needs no eraser; it still needs a financial position, being a money module.
        $this->expectCode(ErrorCode::FinancialEnforcementUnavailable, fn () => $this->order($this->directory($this->modules(eraser: false, position: false, shopPersonalData: false)), $personId));

        $dir = $this->directory();
        foreach (['funds' => 'no_unsettled_funds', 'disputes' => 'no_open_disputes'] as $what => $guard) {
            $this->{$what}[self::B] = true; // the revoked PERSONA counts too
            $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->order($dir, $personId), $guard);
            $this->{$what} = [];
        }
        $id = Id::of(IdType::Person, $personId);
        $hold = $dir->placeLegalHold($this->request(), $id, 'court-2026-17', 'subpoena');
        self::valid('identity/person-legal-hold', $hold);
        self::assertSame($hold, $dir->placeLegalHold($this->request(), $id, 'court-2026-17', 'again'), 'placing it again changes nothing');
        $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->order($dir, $personId), 'no_legal_holds');
        self::assertNotNull($dir->releaseLegalHold($this->request(), $id, 'court-2026-17', 'case closed')['released_at']);
        $this->hub->exec("INSERT INTO silokit_legal_holds (silo_id, hold_ref) VALUES ('" . self::B . "', 'audit-2026')");
        $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->order($dir, $personId), 'no_legal_holds');
        $this->hub->exec("UPDATE silokit_legal_holds SET released_at = now() WHERE silo_id = '" . self::B . "'");
        $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->order($dir, $personId, '  '), 'retention_plan');

        self::assertSame('active', $this->scalar('SELECT status FROM silokit_persons WHERE person_id = :p', $personId), 'nothing was written');
        self::assertSame(0, (int) $this->scalar('SELECT count(*) FROM silokit_tombstones WHERE subject_ref = :p', $personId));
        $this->expectCode(ErrorCode::ResourceNotFound, fn () => $dir->erasure($this->request(), $id));
    }

    public function testAnOrderRevokesAtOnceAndApplyingErasesEveryScope(): void
    {
        $dir = $this->directory();
        [$personId, [$a, $b]] = $this->person($dir);
        $key = 'order-' . bin2hex(random_bytes(8));
        $erasure = $this->order($dir, $personId, key: $key);
        self::valid('identity/erasure', $erasure);
        self::assertSame(['ordered', ['hub', 'silo', 'silo'], [null, self::A, self::B]],
            [$erasure['status'], array_column($erasure['tombstones'], 'scope'), array_column($erasure['tombstones'], 'silo_id')]);
        self::assertSame(CanonicalJson::encode($erasure), CanonicalJson::encode($this->order($dir, $personId, key: $key)), 'a retry replays (jsonb reorders keys)');
        $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->order($dir, $personId), 'person_not_erased');
        self::assertSame('erased', $this->scalar('SELECT status FROM silokit_persons WHERE person_id = :p', $personId));
        self::assertSame(['revoked', 'revoked'], $this->hub->query("SELECT status FROM silokit_personas WHERE person_id = '{$personId}' ORDER BY silo_id")->fetchAll(\PDO::FETCH_COLUMN));
        self::assertSame('Thandi Nkosi', $this->scalar('SELECT display_name FROM silokit_persons WHERE person_id = :p', $personId), 'erased only when applied');
        self::assertSame(['PersonErasureOrdered'], $this->events($personId));

        self::assertSame(['applied' => 3, 'failed' => 0, 'completed' => 1], $this->erasures->apply($this->service(self::A)));
        self::assertSame([['silo' => self::A, 'personas' => [$a]], ['silo' => self::B, 'personas' => [$b]]], $this->erased);
        self::assertSame(array_fill(0, 2, ['sms:+27821234511', 'whatsapp:+27821234511']), $this->addressed, 'each Silo eraser is given the PERSON\'s phones');
        self::assertSame([$personId], $this->finals, 'phones erased last, once every tombstone is applied');
        self::assertNull($this->scalar('SELECT display_name FROM silokit_persons WHERE person_id = :p', $personId));
        self::assertNull($this->scalar('SELECT preferred_locale FROM silokit_persons WHERE person_id = :p', $personId));
        self::assertSame(0, (int) $this->scalar('SELECT count(*) FROM silokit_auth_refs WHERE person_id = :p', $personId));
        self::assertSame('{}', $this->scalar('SELECT attributes::text FROM silokit_personas WHERE persona_id = :p', $a));
        $done = $dir->erasure($this->request(), Id::of(IdType::Person, $personId));
        self::valid('identity/erasure', $done);
        self::assertSame(['applied', '2026-12-17T10:00:00Z'], [$done['status'], $done['applied_at']]);
        self::assertSame(['PersonErasureOrdered', 'PersonErased'], $this->events($personId));
        self::assertSame(['applied' => 0, 'failed' => 0, 'completed' => 0], $this->erasures->apply($this->service(self::A)), 'safe to repeat');

        // The Hub keeps reports, never the name; the Silo audit records each eraser's report.
        $hubAudit = implode("\n", $this->hub->query('SELECT record::text FROM silokit_hub_audit_records')->fetchAll(\PDO::FETCH_COLUMN));
        self::assertStringNotContainsString('Thandi', $hubAudit . implode("\n", $this->hub->query('SELECT event::text FROM silokit_hub_outbox')->fetchAll(\PDO::FETCH_COLUMN)));
        self::assertStringContainsString('"eraser": "module:core"', $hubAudit);
        $siloAudit = implode("\n", self::$admin->query("SELECT record::text FROM silokit_audit_records WHERE record ->> 'action' = 'ERASE'")->fetchAll(\PDO::FETCH_COLUMN));
        self::assertSame(2, substr_count($siloAudit, '"eraser": "module:shop"'));

        // Spec 9.3: a restored Silo runs its erasers again before it is used.
        self::assertSame(1, $this->erasures->reapplySilo($this->service(self::A), SiloId::of(self::A)));
        self::assertSame(['silo' => self::A, 'personas' => [$a]], end($this->erased));
        $this->hub->prepare('UPDATE silokit_persons SET display_name = :n WHERE person_id = :p')->execute(['n' => 'Thandi Nkosi', 'p' => $personId]); // as a Hub restore would bring back
        self::assertGreaterThanOrEqual(1, $this->erasures->reapplyHub($this->service(self::A)));
        self::assertNull($this->scalar('SELECT display_name FROM silokit_persons WHERE person_id = :p', $personId), 'a restored Hub is erased again');
        self::assertSame([$personId, $personId], array_values(array_filter($this->finals, static fn (string $p): bool => $p === $personId)), 'and its final step too');
        self::assertSame([], end($this->addressed), 'after the final step, a restored Silo is erased without addresses');
    }

    /** D68, phones erased last: a failing final Hub step leaves the erasure ordered, signalled when late, and runs again. */
    public function testAFailingFinalStepLeavesTheErasureOpen(): void
    {
        $dir = $this->directory();
        [$personId] = $this->person($dir);
        $this->order($dir, $personId);
        $this->finalFailing = true;
        self::assertSame(['applied' => 3, 'failed' => 0, 'completed' => 0], $this->erasures->apply($this->service(self::A)));
        $open = $dir->erasure($this->request(), Id::of(IdType::Person, $personId));
        self::assertSame(['ordered', null], [$open['status'], $open['applied_at']], 'every tombstone applied, the phones not yet erased');
        self::assertSame(['PersonErasureOrdered'], $this->events($personId));
        $this->finalFailing = false;
        self::assertSame(['applied' => 0, 'failed' => 0, 'completed' => 1], $this->erasures->apply($this->service(self::A)));
        self::assertSame('applied', $dir->erasure($this->request(), Id::of(IdType::Person, $personId))['status']);
        self::assertSame(['PersonErasureOrdered', 'PersonErased'], $this->events($personId));
    }

    public function testAFailingEraserIsRetriedAndALateErasureIsSignalledOnce(): void
    {
        $dir = $this->directory();
        [$personId] = $this->person($dir);
        $this->order($dir, $personId);
        $this->failing = true;
        self::assertSame(['applied' => 1, 'failed' => 2, 'completed' => 0], $this->erasures->apply($this->service(self::A)), 'the Hub applied, the Silos not');
        self::assertSame('ordered', $dir->erasure($this->request(), Id::of(IdType::Person, $personId))['status']);
        $this->clock->advance(86400);
        $this->erasures->apply($this->service(self::A));
        $this->erasures->apply($this->service(self::A));
        self::assertSame([['identity.erasure_overdue', null, ['person_id' => $personId]]], array_values(array_filter($this->signals,
            static fn (array $s): bool => ($s[2]['person_id'] ?? null) === $personId)), 'once');
        $this->failing = false;
        $this->finalFailing = false;
        self::assertSame(['applied' => 2, 'failed' => 0, 'completed' => 1], $this->erasures->apply($this->service(self::A)));
    }

    public function testAPersonWhoNeverJoinedASiloGetsTheHubTombstoneOnly(): void
    {
        $dir = $this->directory();
        $person = $dir->create($this->request(), 'Sipho', AuthRef::application('shop', 'm-' . bin2hex(random_bytes(4))), IdempotencyKey::of('c-' . bin2hex(random_bytes(8))));
        $erasure = $this->order($dir, $person['person_id']);
        self::assertSame(['hub'], array_column($erasure['tombstones'], 'scope'));
        self::assertSame(['applied' => 1, 'failed' => 0, 'completed' => 1], $this->erasures->apply($this->service(self::A)));
    }

    // ---------------------------------------------------------------- helpers

    private function service(string $silo): SiloContext
    {
        $c = Contexts::service(self::$integration, $silo);

        return new SiloContext($c->siloId, $c->principal, $c->requestId, $c->correlationId, $c->security, $c->roles, 'silo_main', $c->membershipVerifiedAt);
    }

    private function request(): AuthenticatedRequest
    {
        $c = $this->next;

        return new AuthenticatedRequest($c->principal, $c->requestId, $c->correlationId,
            new SecurityContext(null, null, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $c->siloId->value);
    }

    private function scalar(string $sql, string $p): mixed
    {
        $q = $this->hub->prepare($sql);
        $q->execute(['p' => $p]);

        return $q->fetchColumn();
    }

    /** @return list<string> */
    private function events(string $personId): array
    {
        return $this->hub->query("SELECT event ->> 'event_type' FROM silokit_hub_outbox WHERE event -> 'aggregate' ->> 'id' = '{$personId}' ORDER BY (event -> 'aggregate' ->> 'sequence')::int")
            ->fetchAll(\PDO::FETCH_COLUMN);
    }

    private function expectCode(ErrorCode $code, callable $run, ?string $guard = null): void
    {
        try {
            $run();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());
            if ($guard !== null) {
                self::assertStringContainsString("'{$guard}'", $e->getMessage());
            }
        }
    }

    private static function valid(string $schema, array $doc): void
    {
        $dir = getenv('SILOKIT_CONTRACTS_DIR') ?: \dirname(__DIR__, 2) . '/.contracts';
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', rtrim(str_replace('\\', '/', $dir), '/') . '/');
        $result = $v->validate(json_decode((string) json_encode($doc)), "https://silokit.local/contracts/schemas/{$schema}.schema.json");
        self::assertTrue($result->isValid(), json_encode($doc));
    }
}
