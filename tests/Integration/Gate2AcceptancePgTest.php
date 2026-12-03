<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Money\Currency;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Audit\FileSigningKeys;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Kernel;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Operations;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Postgres\PgAuditWriter;
use SiloKit\Core\Postgres\PgPolicyStore;
use SiloKit\Core\Postgres\PgRecoveryReports;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Recovery\ReportRecoveryPause;
use SiloKit\Core\Recovery\Restorer;
use SiloKit\Core\Recovery\RestoreResult;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Ecommerce\Escrow\Escrows;
use SiloKit\Ecommerce\Escrow\Shortfalls;
use SiloKit\Ecommerce\Fee\Fees;
use SiloKit\Ecommerce\Ledger\Ledger;
use SiloKit\Ecommerce\Order\Orders;
use SiloKit\Ecommerce\Payment\PaymentIntents;
use SiloKit\Ecommerce\Payment\Payouts;
use SiloKit\Ecommerce\Payment\ProviderStatus;
use SiloKit\Ecommerce\Payment\TestProvider;
use SiloKit\Ecommerce\Payment\WebhookSecrets;
use SiloKit\Ecommerce\Payment\Webhooks;
use SiloKit\Ecommerce\Reconciliation\Reconciler;
use SiloKit\Ecommerce\Wallet\Wallets;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Freeze\StoredFreezeCheck;
use SiloKit\Security\Mode;
use SiloKit\Security\Postgres\PgFreezeStore;
use SiloKit\Security\Postgres\PgWindowCounter;
use SiloKit\Security\Runtime\RuleSet;
use SiloKit\Security\Runtime\SnifferDog;
use SiloKit\Security\Runtime\SnifferDogSignals;

/**
 * Gate 2 acceptance (spec v12.1.1 §18): "A complete simulated transaction passes financial invariants,
 * including concurrency, duplicate webhook, partial settlement and recovery tests. Real-money
 * operations remain blocked." The tested combination Core pins (D27): module-core, module-security and
 * module-ecommerce, wired for real on PostgreSQL. Contexts come from Hub resolution, Policy from stored
 * documents, denials are audited, Sniffer Dog's rules and freezes live in the Hub, and the restore is
 * Core's own. The test provider is the only payment provider (no real money). Concurrency (PT15, PT17)
 * is proven with separate processes in module-ecommerce against this same Core.
 */
final class Gate2AcceptancePgTest extends PgTestCase implements WebhookSecrets
{
    private const PLATFORM = 'SILO-PLATFORM';

    private static FixedClock $clock;
    private static string $keysDir;
    private static string $checkpointsDir;
    private string $shop;
    private string $secret;
    private Kernel $kernel;
    private PgSiloWork $work;
    private TestProvider $provider;
    private Ledger $ledger;
    private Wallets $wallets;
    private Escrows $escrows;
    private Fees $fees;
    private Shortfalls $shortfalls;
    private Orders $orders;
    private PaymentIntents $intents;
    private Webhooks $webhooks;
    private Payouts $payouts;
    private Reconciler $reconciler;
    private FreezeService $freezes;
    private Operations $operations;
    /** @var array<string, SiloContext> by role */
    private array $as = [];
    private Id $account;
    private array $route;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $hub = self::connect(self::withDb($dsn, self::$hubDb));
        $modules = \dirname(__DIR__, 2) . '/vendor/silokit';
        (new Migrator())->migrate($hub, "{$modules}/module-security/database/migrations/hub", 'module:security');
        (new Migrator())->migrate(self::$admin, "{$modules}/module-ecommerce/database/migrations/silo", 'module:ecommerce');
        foreach ([$hub, self::$admin] as $pdo) {
            $pdo->exec('GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO ' . self::$appRole);
            $pdo->exec('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ' . self::$maintRole);
        }
        $hub->exec('GRANT DELETE ON silokit_security_hits TO ' . self::$appRole);
        self::$clock = new FixedClock(new \DateTimeImmutable('2026-12-02T09:00:00Z'));
        $base = sys_get_temp_dir() . '/silokit-g2-' . bin2hex(random_bytes(4));
        self::$keysDir = "{$base}/keys";
        self::$checkpointsDir = "{$base}/checkpoints";
        mkdir(self::$checkpointsDir, 0700, true);
        (new FileSigningKeys(self::$keysDir))->generate('vault://audit/checkpoint-2026');
        $hub->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES ('" . self::PLATFORM . "', 'platform', 'active', 'ZA', 'Africa/Johannesburg', 'pl-main')");
        self::policy(self::PLATFORM, [
            ['rule_id' => 'restore', 'effect' => 'ALLOW', 'roles' => ['platform_operator'], 'actions' => ['RESTORE'], 'resource_types' => ['silo']],
            ['rule_id' => 'freezes', 'effect' => 'ALLOW', 'roles' => ['security_lead'], 'actions' => ['FREEZE', 'UNFREEZE'], 'resource_types' => ['freeze']],
        ]);
    }

    private static function policy(string $silo, array $rules): void
    {
        $id = (string) Id::generate(IdType::Policy);
        self::$admin->prepare("INSERT INTO silokit_policy_documents (silo_id, policy_id, version, document, active) VALUES (?, ?, '1.0.0', ?::jsonb, true)")
            ->execute([$silo, $id, json_encode(['policy_id' => $id, 'version' => '1.0.0', 'silo_id' => $silo, 'rules' => $rules], JSON_THROW_ON_ERROR)]);
    }

    public function secret(string $secretRef): string
    {
        return $this->secret;
    }

    protected function setUp(): void
    {
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $hubAdmin = self::connect(self::withDb($dsn, self::$hubDb));
        $this->shop = 'SILO-G2' . strtoupper(bin2hex(random_bytes(3)));
        $this->secret = bin2hex(random_bytes(24));
        $hubAdmin->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES ('{$this->shop}', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'pl-main')");
        $sniffer = Id::generate(IdType::ServicePrincipal);
        $is = static fn (string $attribute): array => [['attribute' => $attribute, 'operator' => 'is_true']];
        self::policy($this->shop, [
            ['rule_id' => 'buyer', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['CREATE'], 'resource_types' => ['order', 'escrow', 'payment_intent']],
            ['rule_id' => 'buyer-confirms', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['CONFIRM'], 'resource_types' => ['order'], 'conditions' => $is('is_buyer')],
            ['rule_id' => 'buyer-releases', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['RELEASE'], 'resource_types' => ['escrow'], 'conditions' => $is('is_payer')],
            ['rule_id' => 'buyer-disputes', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['DISPUTE'], 'resource_types' => ['escrow'], 'conditions' => $is('is_payer')],
            ['rule_id' => 'seller-products', 'effect' => 'ALLOW', 'roles' => ['seller'], 'actions' => ['CREATE'], 'resource_types' => ['product']],
            ['rule_id' => 'seller-ships', 'effect' => 'ALLOW', 'roles' => ['seller'], 'actions' => ['SHIP', 'DELIVER'], 'resource_types' => ['order'], 'conditions' => $is('is_seller')],
            ['rule_id' => 'seller-withdraws', 'effect' => 'ALLOW', 'roles' => ['seller'], 'actions' => ['WITHDRAW'], 'resource_types' => ['payout'], 'conditions' => $is('is_owner')],
            ['rule_id' => 'support-resolves', 'effect' => 'ALLOW', 'roles' => ['support'], 'actions' => ['APPROVE'], 'resource_types' => ['dispute']],
            ['rule_id' => 'support-refunds', 'effect' => 'ALLOW', 'roles' => ['support'], 'actions' => ['REFUND'], 'resource_types' => ['escrow']],
            ['rule_id' => 'payments', 'effect' => 'ALLOW', 'roles' => ['payments'], 'actions' => ['RECEIVE_WEBHOOK'], 'resource_types' => ['payment_intent']],
            ['rule_id' => 'payments-reversals', 'effect' => 'ALLOW', 'roles' => ['payments'], 'actions' => ['RECORD_REVERSAL'], 'resource_types' => ['escrow']],
            ['rule_id' => 'finance-fees', 'effect' => 'ALLOW', 'roles' => ['finance'], 'actions' => ['CREATE', 'CONFIGURE', 'COLLECT'],
                'resource_types' => ['fee_rule', 'fee_collection', 'fee_entitlement']],
            ['rule_id' => 'finance-shortfall', 'effect' => 'ALLOW', 'roles' => ['finance'], 'actions' => ['COLLECT', 'WRITE_OFF'], 'resource_types' => ['reversal_receivable']],
            ['rule_id' => 'sniffer', 'effect' => 'ALLOW', 'service_principal_ids' => [$sniffer->value], 'actions' => ['FREEZE'], 'resource_types' => ['freeze']],
        ]);

        $app = ['username' => self::$appRole, 'password' => self::$appPassword];
        $maint = ['username' => self::$maintRole, 'password' => self::$appPassword];
        $connections = ['hub' => ['dsn' => self::withDb($dsn, self::$hubDb)] + $app, 'hub_maint' => ['dsn' => self::withDb($dsn, self::$hubDb)] + $maint,
            'silo_main' => ['dsn' => self::withDb($dsn, self::$siloDb)] + $app, 'silo_maint' => ['dsn' => self::withDb($dsn, self::$siloDb)] + $maint];
        $signals = new class () implements SecuritySignals {
            public ?SecuritySignals $target = null;

            public function observe(string $type, ?SiloId $siloId, array $attributes, ?Money $amount = null): SignalDecision
            {
                return $this->target?->observe($type, $siloId, $attributes, $amount) ?? SignalDecision::Allow;
            }
        };
        $this->kernel = Kernel::postgres(['connections' => $connections, 'hub_connection' => 'hub', 'placements' => ['pl-main' => 'silo_main']],
            new Registry([], '0.1.0', '0.2.0'), self::$clock, $signals);
        $this->operations = new Operations(['connections' => $connections, 'hub_connection' => 'hub', 'hub_maintenance_connection' => 'hub_maint',
            'maintenance' => ['pl-main' => 'silo_maint'], 'signing' => ['keys_dir' => self::$keysDir, 'key_ref' => 'vault://audit/checkpoint-2026'],
            'checkpoints_dir' => self::$checkpointsDir, 'placements' => ['pl-main' => 'silo_main']], $this->kernel, self::$clock);

        foreach (['buyer' => $this->shop, 'seller' => $this->shop, 'support' => $this->shop, 'payments' => $this->shop, 'finance' => $this->shop, 'platform' => $this->shop,
            'platform_operator' => self::PLATFORM, 'security_lead' => self::PLATFORM] as $role => $silo) {
            $person = Id::generate(IdType::Person);
            $persona = Id::generate(IdType::Persona);
            $hubAdmin->exec("INSERT INTO silokit_persons (person_id, status) VALUES ('{$person}', 'active')");
            $hubAdmin->exec("INSERT INTO silokit_personas (persona_id, person_id, silo_id, role, status) VALUES ('{$persona}', '{$person}', '{$silo}', '{$role}', 'active')");
            $this->as[$role] = $this->kernel->context(new AuthenticatedRequest(Principal::persona($person, $persona), Id::generate(IdType::Request), Id::generate(IdType::Correlation),
                new SecurityContext('198.51.100.' . \count($this->as), 'device-' . $role, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $silo), live: true);
        }

        // The unit of work is also the modules' Authorization: Policy inside their transactions (Kernel::work()).
        $this->work = $this->kernel->work();
        $authorization = $this->work;
        $hub = self::appConnections()->get('hub');
        $store = new PgFreezeStore($hub);
        $freezeCheck = new StoredFreezeCheck($store);
        // Sniffer Dog on its own connections (its own sessions): a freeze it decides on while an
        // application's unit of work is open is authorized and audited without touching that transaction.
        $snifferTx = new SiloTransaction(new PgConnections($connections));
        $snifferAudit = new PgAuditWriter($snifferTx, self::$clock);
        $this->freezes = new FreezeService($store, new Authorizer(new StoredPolicy(new PgPolicyStore($snifferTx)), $snifferAudit), $snifferAudit,
            self::$clock, Mode::GuardDog, SiloId::of(self::PLATFORM));
        $snifferIn = fn (SiloId $silo): SiloContext => new SiloContext($silo, Principal::service($sniffer), Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext(null, null, AuthenticationAssurance::ServiceCredential, RiskLevel::Low), [], 'silo_main', new \DateTimeImmutable());
        $signals->target = new SnifferDogSignals(new SnifferDog(RuleSet::defaults(), new PgWindowCounter($hub), $this->freezes, $freezeCheck, $snifferIn, self::$clock, Mode::GuardDog));

        $this->provider = new TestProvider();
        $this->ledger = new Ledger(self::$clock);
        $this->wallets = new Wallets($this->ledger, $freezeCheck, self::$clock);
        $this->fees = new Fees($this->ledger, $this->wallets, $authorization, self::$clock);
        $this->escrows = new Escrows($this->ledger, $this->wallets, $authorization, $freezeCheck, self::$clock, $this->fees);
        $this->shortfalls = new Shortfalls($this->ledger, $this->wallets, $authorization);
        $this->orders = new Orders($this->escrows, $authorization, self::$clock, $signals);
        $this->intents = new PaymentIntents([TestProvider::NAME => $this->provider], $this->escrows, $authorization, self::$clock, $this->orders);
        $this->webhooks = new Webhooks($this->intents, $this, self::$clock, $signals);
        $this->payouts = new Payouts($this->ledger, $this->wallets, $authorization, $freezeCheck, new ReportRecoveryPause(new PgRecoveryReports($hub)), self::$clock);
        $this->reconciler = new Reconciler($this->work, $this->intents, $this->wallets, fn (SiloId $s): SiloContext => $this->as['finance'], self::$clock);
        $this->account = Id::generate(IdType::ProviderAccount);
        $this->route = ['endpoint_ref' => Id::generate(IdType::WebhookEndpoint)->value, 'silo_id' => $this->shop, 'provider' => TestProvider::NAME,
            'provider_account_id' => $this->account->value, 'integration_config_ref' => 'cfg-test', 'secret_ref' => 'vault://payments/webhooks', 'status' => 'active'];
    }

    private function as(string $role, callable $fn): mixed
    {
        return $this->work->run($this->as[$role], fn (WorkTransaction $tx) => $fn($tx, $this->as[$role]));
    }

    private static function code(callable $fn): ?string
    {
        try {
            $fn();
        } catch (SiloKitException $e) {
            return $e->errorCode->value;
        }

        return null;
    }

    private function silo(string $sql): mixed
    {
        return self::$admin->query(str_replace('{silo}', $this->shop, $sql))->fetchColumn();
    }

    /** Places, checks out and pays an order through a signed webhook and the provider's API. @return array{0: string, 1: string} order, escrow */
    private function paidOrder(int $unitMinor, int $quantity): array
    {
        $product = $this->as('seller', fn ($tx, $who) => $this->orders->createProduct($tx, $who, 'Vetkoek box', Money::of($unitMinor, 'ZAR')))['product_id'];
        $order = $this->as('buyer', fn ($tx, $who) => $this->orders->create($tx, $who, ['seller_persona_id' => $this->as['seller']->principal->personaId->value,
            'lines' => [['product_id' => $product, 'quantity' => $quantity]]], IdempotencyKey::of(bin2hex(random_bytes(10)))));
        $this->as('buyer', fn ($tx, $who) => $this->orders->checkout($tx, $who, Id::of(IdType::Order, $order['order_id'])));
        $escrow = (string) $this->silo("SELECT escrow_id FROM ecommerce_orders WHERE order_id = '{$order['order_id']}'");
        $intent = $this->as('buyer', fn ($tx, $who) => $this->intents->create($tx, $who, Id::of(IdType::Escrow, $escrow), TestProvider::NAME, $this->account));
        $ref = $this->provider->startCollection($intent);
        $this->as('payments', fn ($tx, $who) => $this->intents->submitted($tx, $who, Id::of(IdType::PaymentIntent, $intent['payment_intent_id']), $ref));
        $event = ['id' => 'evt_' . bin2hex(random_bytes(5)), 'type' => 'collection_confirmed', 'account' => $this->account->value, 'reference' => $ref,
            'merchant_reference' => $intent['payment_intent_id'], 'amount' => $order['total']];
        foreach (['recorded_no_effect', 'duplicate_ignored'] as $expected) {
            [$body, $headers] = TestProvider::signed($event, $this->secret, self::$clock->now()->value->getTimestamp());
            self::assertSame($expected, $this->as('payments', fn ($tx, $who) => $this->webhooks->process($tx, $who, $this->route, $body, $headers))['outcome'], 'duplicate webhook');
        }
        [$forged, $headers] = TestProvider::signed(['amount' => ['amount' => '1', 'currency' => 'ZAR']] + $event, bin2hex(random_bytes(24)), self::$clock->now()->value->getTimestamp());
        self::assertSame('quarantined', $this->as('payments', fn ($tx, $who) => $this->webhooks->process($tx, $who, $this->route, $forged, $headers))['outcome'], 'forged webhook');
        self::assertSame('awaiting_payment', $this->silo("SELECT status FROM ecommerce_orders WHERE order_id = '{$order['order_id']}'"), 'no webhook pays an order');
        $this->provider->collections[$ref] = new ProviderStatus('collected', $this->account->value, $ref, Money::fromContract($order['total']), self::$clock->now()->toString(), true);
        $this->intents->verify($this->work, $this->as['payments'], Id::of(IdType::PaymentIntent, $intent['payment_intent_id']));

        return [$order['order_id'], $escrow];
    }

    private function sellerWallet(): array
    {
        return $this->as('seller', fn ($tx, $who) => $this->wallets->open($tx, $who, $who->principal->personaId, Currency::of('ZAR')));
    }

    private function available(): string
    {
        $wallet = $this->sellerWallet();

        return $this->as('seller', fn ($tx, $who) => $this->wallets->projection($tx, $who, Id::of(IdType::Wallet, $wallet['wallet_id'])))['balances']['available'];
    }

    private function withdraw(int $minor): array
    {
        $wallet = $this->sellerWallet();
        $evidence = ['operation' => 'withdraw', 'evidence_id' => Id::generate(IdType::Evidence)->value, 'silo_id' => $this->shop,
            'amount' => ['amount' => (string) $minor, 'currency' => 'ZAR'], 'collected_at' => self::$clock->now()->toString(), 'source' => 'provider_settlement_record',
            'submitted_by' => 'settlement-import', 'independent_approver' => null, 'policy_decision_id' => Id::generate(IdType::Decision)->value,
            'audit_id' => Id::generate(IdType::Audit)->value, 'idempotency_key_hash' => 'sha256:' . hash('sha256', 'w'), 'wallet_id' => $wallet['wallet_id'],
            'funds_settled' => true, 'funds_reconciled' => true, 'sufficient_withdrawable_balance' => true, 'destination_verified' => true,
            'destination_ref' => 'bank:seller-001', 'hold_or_freeze' => false, 'kyc_aml' => 'passed', 'kyc_aml_basis' => 'test mode', 'unresolved_provider_outcome' => false];

        return $this->as('seller', fn ($tx, $who) => $this->payouts->request($tx, $who, ['wallet_id' => $wallet['wallet_id'],
            'amount' => ['amount' => (string) $minor, 'currency' => 'ZAR'], 'destination_ref' => 'bank:seller-001'], $evidence, IdempotencyKey::of(bin2hex(random_bytes(10)))));
    }

    /** The financial invariants, checked on the whole Silo. */
    private function assertFinancialInvariants(): void
    {
        self::assertSame(0, (int) $this->silo("SELECT count(*) FROM (SELECT l.currency FROM ecommerce_journal_lines l JOIN ecommerce_journals j USING (journal_id)
            WHERE j.silo_id = '{silo}' GROUP BY l.currency HAVING sum(CASE l.direction WHEN 'debit' THEN l.amount_minor ELSE -l.amount_minor END) <> 0) x"),
            'the whole Ledger balances per currency');
        self::assertSame(0, (int) $this->silo("SELECT count(*) FROM ecommerce_escrows WHERE silo_id = '{silo}' AND funded <> held + released + refunded + fee_allocated + reversed"),
            'every escrow: funded = held + released + refunded');
        $runs = array_column($this->reconciler->run($this->as['finance']), 'status', 'type');
        self::assertSame(['ledger_integrity' => 'passed', 'wallet_projection' => 'passed', 'escrow' => 'passed', 'provider' => 'passed'], $runs);
        $records = array_map(static fn (array $r): array => get_object_vars(json_decode($r['record'], false)),
            self::$admin->query("SELECT record::text AS record FROM silokit_audit_records WHERE silo_id = '{$this->shop}' ORDER BY sequence")->fetchAll());
        self::assertGreaterThan(10, \count($records));
        self::assertTrue(AuditChain::verify($records), 'the Silo audit chain is intact');
        self::assertSame(0, (int) $this->silo("SELECT count(*) FROM ecommerce_payment_intents WHERE silo_id = '{silo}' AND mode <> 'test'"), 'no real money');
    }

    public function testACompleteSimulatedTransactionPassesTheFinancialInvariants(): void
    {
        [$order, $escrow] = $this->paidOrder(4500, 2);
        self::assertSame(['paid', 'HELD'], [$this->silo("SELECT status FROM ecommerce_orders WHERE order_id = '{$order}'"),
            $this->silo("SELECT state FROM ecommerce_escrows WHERE escrow_id = '{$escrow}'")]);
        $hub = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        self::assertGreaterThan(0, (int) $hub->query('SELECT count(*) FROM silokit_security_hits')->fetchColumn(), 'Sniffer Dog counted the order and the forged webhook');

        // PT08: a buyer may not refund; the denial is audited in the Silo stream.
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->as('buyer', fn ($tx, $who) => $this->escrows->refund($tx, $who, Id::of(IdType::Escrow, $escrow),
            ['amount' => ['amount' => '9000', 'currency' => 'ZAR'], 'evidence_id' => Id::generate(IdType::Evidence)->value, 'reason' => 'I want it back',
                'expected_version' => (int) $this->silo("SELECT version FROM ecommerce_escrows WHERE escrow_id = '{$escrow}'")],
            [], IdempotencyKey::of(bin2hex(random_bytes(10)))))));
        self::assertSame(1, (int) $this->silo("SELECT count(*) FROM silokit_audit_records WHERE silo_id = '{silo}' AND record->>'action' = 'REFUND' AND record->>'result' = 'denied'"));

        $this->as('seller', fn ($tx, $who) => $this->orders->ship($tx, $who, Id::of(IdType::Order, $order)));
        $this->as('seller', fn ($tx, $who) => $this->orders->deliver($tx, $who, Id::of(IdType::Order, $order)));

        // Sniffer Dog: a platform freeze on the order stops its release; lifting it lets the sale finish.
        $freeze = $this->freezes->freeze($this->as['security_lead'], FreezeScope::Order, $order, 'suspicious delivery claim', ['case-1'],
            Timestamp::fromDateTime(self::$clock->now()->value->modify('+1 day')), [], null, false, null, SiloId::of($this->shop));
        $confirm = fn () => $this->as('buyer', fn ($tx, $who) => $this->orders->confirm($tx, $who, Id::of(IdType::Order, $order), IdempotencyKey::of('confirm-' . $order)));
        self::assertSame('FROZEN', self::code($confirm));
        self::assertSame('delivered', $this->silo("SELECT status FROM ecommerce_orders WHERE order_id = '{$order}'"), 'nothing half-done');
        $this->freezes->lift($this->as['security_lead'], $freeze['freeze_id'], 'checked with the courier', true);
        self::assertSame('completed', $confirm()['status']);
        self::assertSame('9000', $this->available());

        $this->reconciler->run($this->as['finance']);
        $payout = $this->withdraw(5000);
        $this->as('seller', fn ($tx, $who) => $this->payouts->submit($tx, $who, Id::of(IdType::Payout, $payout['payout_id'])));
        self::assertSame('succeeded', $this->as('seller', fn ($tx, $who) => $this->payouts->outcome($tx, $who, Id::of(IdType::Payout, $payout['payout_id']), 'succeeded', 'bank-1'))['status']);
        self::assertSame('4000', $this->available());

        $this->assertFinancialInvariants();
    }

    /**
     * Fees (F2) and chargebacks (F3, PT19), decided 3 Dec 2026, under stored Policy: the seller is paid
     * net of the fee, the platform collects its fees into its own wallet in the shop's Silo, and a
     * chargeback after completion leaves the sale's history alone while the seller repays it.
     */
    public function testFeesAreCollectedAndAChargebackAfterCompletionIsBorneByTheSeller(): void
    {
        $rule = Id::generate(IdType::FeeRule)->value;
        $this->as('finance', fn ($tx, $who) => $this->fees->define($tx, $who, ['fee_rule_id' => $rule, 'version' => '1.0.0', 'type' => 'basis_points',
            'basis_points' => 1000, 'rounding' => 'half_up', 'payer' => 'seller', 'effective_from' => '2026-01-01T00:00:00Z']));
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->as('seller', fn ($tx, $who) => $this->fees->define($tx, $who, ['fee_rule_id' => Id::generate(IdType::FeeRule)->value,
            'version' => '1.0.0', 'type' => 'basis_points', 'basis_points' => 0, 'rounding' => 'half_up', 'payer' => 'seller', 'effective_from' => '2026-01-01T00:00:00Z']))),
            'a seller cannot set their own fees');

        [$order, $escrow] = $this->paidOrder(4500, 2);
        $this->as('seller', fn ($tx, $who) => $this->orders->deliver($tx, $who, Id::of(IdType::Order, $order)));
        self::assertSame('completed', $this->as('buyer', fn ($tx, $who) => $this->orders->confirm($tx, $who, Id::of(IdType::Order, $order), IdempotencyKey::of('confirm-' . $order)))['status']);
        self::assertSame('8100', $this->available(), '9000 less the 10% fee');
        self::assertSame(['RELEASED', '8100', '900'], [$this->silo("SELECT state FROM ecommerce_escrows WHERE escrow_id = '{$escrow}'"),
            (string) $this->silo("SELECT released FROM ecommerce_escrows WHERE escrow_id = '{$escrow}'"), (string) $this->silo("SELECT fee_allocated FROM ecommerce_escrows WHERE escrow_id = '{$escrow}'")]);

        $platform = $this->as['platform']->principal->personaId;
        $this->as('finance', fn ($tx, $who) => $this->fees->setPlatformPersona($tx, $who, $platform));
        self::assertCount(1, $this->as('finance', fn ($tx, $who) => $this->fees->collect($tx, $who, Currency::of('ZAR'))));
        $platformWallet = $this->as('platform', fn ($tx, $who) => $this->wallets->open($tx, $who, $platform, Currency::of('ZAR')));
        self::assertSame('900', $this->as('platform', fn ($tx, $who) => $this->wallets->projection($tx, $who, Id::of(IdType::Wallet, $platformWallet['wallet_id'])))['balances']['available']);

        // PT19: a chargeback on the completed sale. The sale's history stays; the seller owes it and repays from their wallet.
        $before = $this->silo("SELECT row_to_json(e)::text FROM (SELECT state, funded, held, released, fee_allocated, reversed, version FROM ecommerce_escrows WHERE escrow_id = '{$escrow}') e");
        $case = $this->as('payments', fn ($tx, $who) => $this->escrows->notifyReversal($tx, $who, Id::of(IdType::Escrow, $escrow), 'chargeback', Money::of(9000, 'ZAR'), 'cb-g2-1', 'evt-cb-g2-1'));
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->as('buyer', fn ($tx, $who) => $this->escrows->confirmReversal($tx, $who, Id::of(IdType::Case_, $case['case_id'])))));
        $done = $this->as('payments', fn ($tx, $who) => $this->escrows->confirmReversal($tx, $who, Id::of(IdType::Case_, $case['case_id'])));
        self::assertSame(['confirmed', '0', '9000'], [$done['status'], $done['applied_to_held']['amount'], $done['shortfall']['amount']]);
        self::assertSame($before, $this->silo("SELECT row_to_json(e)::text FROM (SELECT state, funded, held, released, fee_allocated, reversed, version FROM ecommerce_escrows WHERE escrow_id = '{$escrow}') e"),
            'a completed sale is never rewritten');
        $seller = $this->as['seller']->principal->personaId;
        self::assertSame(8100, $this->as('finance', fn ($tx, $who) => $this->shortfalls->collect($tx, $who, $seller, Currency::of('ZAR')))->minor, 'all the seller has');
        self::assertSame('0', $this->available());
        self::assertSame(900, $this->as('finance', fn ($tx, $who) => $this->shortfalls->owed($tx, $who, $seller, Currency::of('ZAR')))->minor);
        $this->as('finance', fn ($tx, $who) => $this->shortfalls->writeOff($tx, $who, $seller, Money::of(900, 'ZAR'), 'platform absorbs the fee part of the chargeback'));
        self::assertSame(0, $this->as('finance', fn ($tx, $who) => $this->shortfalls->owed($tx, $who, $seller, Currency::of('ZAR')))->minor);

        $this->assertFinancialInvariants();
    }

    public function testSnifferDogFreezesAnAccountPlacingOrdersTooFastAndTheFreezeIsAudited(): void
    {
        $product = $this->as('seller', fn ($tx, $who) => $this->orders->createProduct($tx, $who, 'Vetkoek box', Money::of(100, 'ZAR')))['product_id'];
        $place = fn () => $this->as('buyer', fn ($tx, $who) => $this->orders->create($tx, $who, ['seller_persona_id' => $this->as['seller']->principal->personaId->value,
            'lines' => [['product_id' => $product, 'quantity' => 1]]], IdempotencyKey::of(bin2hex(random_bytes(10)))));
        for ($i = 0; $i < 10; ++$i) {
            $place();
        }
        self::assertSame('RATE_LIMITED', self::code($place), 'the 11th order in a minute (v12 smell 7)');
        $hub = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        $freeze = $hub->query("SELECT freeze_id, scope, target_ref, record->>'audit_id' AS audit_id FROM silokit_freezes WHERE silo_id = '{$this->shop}'")->fetch();
        self::assertSame(['account', $this->as['buyer']->principal->personaId->value], [$freeze['scope'], $freeze['target_ref']], 'the account is frozen');
        self::assertSame(1, (int) $this->silo("SELECT count(*) FROM silokit_audit_records WHERE audit_id = '{$freeze['audit_id']}'"), 'and the freeze is audited');
        self::assertSame(10, (int) $this->silo("SELECT count(*) FROM ecommerce_orders WHERE silo_id = '{silo}'"), 'the refused order left nothing behind');
    }

    public function testPartialSettlementAndRecoveryKeepMoneyOffUntilTheBooksAgree(): void
    {
        // A sale, then a dispute resolved 60/40: a release to the seller and a refund through the provider.
        [, $escrow] = $this->paidOrder(10000, 1);
        $dispute = $this->as('buyer', fn ($tx, $who) => $this->escrows->openDispute($tx, $who, Id::of(IdType::Escrow, $escrow), 'half the order missing'));
        $this->as('support', fn ($tx, $who) => $this->escrows->resolveDispute($tx, $who, Id::of(IdType::Dispute, $dispute['dispute_id']),
            ['release_gross' => ['amount' => '6000', 'currency' => 'ZAR'], 'refund' => ['amount' => '4000', 'currency' => 'ZAR'], 'reason' => 'split']));
        $refundLeg = (string) $this->silo("SELECT escrow_leg_id FROM ecommerce_escrow_legs WHERE escrow_id = '{$escrow}' AND kind = 'refund'");
        $this->as('payments', fn ($tx, $who) => $this->escrows->legOutcome($tx, $who, Id::of(IdType::EscrowLeg, $refundLeg), 'unknown'));
        self::assertSame('6000', $this->available());

        self::assertFalse($this->reconciler->reconcile(SiloId::of($this->shop))['provider_reconciliation'], 'an unknown refund keeps money off');

        // Restore (Core's own procedure, on PostgreSQL). The financial module answers the money checks.
        $restorer = new class () implements Restorer {
            public function restore(SiloId $siloId, string $placementRef, Timestamp $pointInTime): RestoreResult
            {
                return new RestoreResult($pointInTime, true);
            }
        };
        self::$clock->advance(600);
        $report = $this->operations->restore($restorer, $this->reconciler)->run($this->as['platform_operator'], SiloId::of($this->shop),
            Timestamp::fromDateTime(self::$clock->now()->value->modify('-5 minutes')), Timestamp::fromDateTime(self::$clock->now()->value->modify('-6 minutes')), 'disk failure drill');
        self::assertSame([true, false, false], [$report->isEnabled('access'), $report->isEnabled('withdrawal'), $report->isEnabled('escrow_release')],
            'the shop reopens; money stays off');
        self::assertSame('RECOVERY_MODE', self::code(fn () => $this->withdraw(1000)), 'withdrawals are paused after the restore');

        // The provider's answer arrives; reconciliation passes; money resumes in a new report.
        $this->as('payments', fn ($tx, $who) => $this->escrows->legOutcome($tx, $who, Id::of(IdType::EscrowLeg, $refundLeg), 'succeeded', 'refund-1'));
        self::assertSame('SETTLED_SPLIT', $this->silo("SELECT state FROM ecommerce_escrows WHERE escrow_id = '{$escrow}'"));
        self::assertSame(['funded' => '10000', 'held' => '0', 'released' => '6000', 'refunded' => '4000'], array_intersect_key(
            $this->as('finance', fn ($tx) => $this->escrows->escrow($tx, Id::of(IdType::Escrow, $escrow)))['amounts'], array_flip(['funded', 'held', 'released', 'refunded'])),
            'partial settlement preserves the escrow totals (PT18)');
        $resumed = $this->operations->restore($restorer, $this->reconciler)->resumeMoney($this->as['platform_operator'], SiloId::of($this->shop));
        self::assertTrue($resumed->isEnabled('withdrawal'));
        self::assertSame('reserved', $this->withdraw(1000)['status'], 'money resumed only after reconciliation (PT22)');

        $this->assertFinancialInvariants();
    }
}
