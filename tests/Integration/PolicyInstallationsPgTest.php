<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Change\SensitiveChanges;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Postgres\PgPolicyInstallations;
use SiloKit\Core\Postgres\PgPolicyStore;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;

/**
 * Rule policy.install and the policy-document lifecycle against the real Silo and Hub databases: a
 * document becomes active only through its approved security_policy change, and the Policy that
 * evaluation reads changes with it.
 */
final class PolicyInstallationsPgTest extends PgTestCase
{
    private const SHOP = 'SILO-POL-SHOP';
    private const ADMIN_RULES = [
        ['rule_id' => 'admin', 'effect' => 'ALLOW', 'roles' => ['admin'], 'actions' => ['PROPOSE', 'ACTIVATE', 'REJECT', 'READ'], 'resource_types' => ['policy']],
        ['rule_id' => 'admin-change', 'effect' => 'ALLOW', 'roles' => ['admin'], 'actions' => ['PROPOSE', 'VALIDATE', 'EXECUTE'], 'resource_types' => ['change']],
        ['rule_id' => 'approver', 'effect' => 'ALLOW', 'roles' => ['approver'], 'actions' => ['APPROVE', 'VALIDATE'], 'resource_types' => ['change']],
        ['rule_id' => 'approver-policy', 'effect' => 'ALLOW', 'roles' => ['approver'], 'actions' => ['REJECT', 'READ'], 'resource_types' => ['policy']],
    ];
    private const BUYER_READS_ORDERS = ['rule_id' => 'buyer', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['READ'], 'resource_types' => ['order']];

    private static string $seeded;
    private PgPolicyInstallations $installations;
    private SensitiveChanges $changes;
    private StoredPolicy $policy;
    private SiloContext $operator;
    private SiloContext $approver;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$seeded = Id::generate(IdType::Policy)->value;
        $doc = ['policy_id' => self::$seeded, 'version' => '1.0.0', 'silo_id' => self::SHOP, 'rules' => self::ADMIN_RULES];
        self::$admin->prepare("INSERT INTO silokit_policy_documents (silo_id, policy_id, version, document, active) VALUES (?, ?, '1.0.0', ?::jsonb, true)")
            ->execute([self::SHOP, self::$seeded, json_encode($doc)]);
    }

    protected function setUp(): void
    {
        $clock = new FixedClock();
        $recorder = new AuditRecorder(new InMemoryAuditLog(), $clock);
        $tx = self::tx();
        $this->policy = new StoredPolicy(new PgPolicyStore($tx));
        $authorizer = new Authorizer($this->policy, $recorder);
        $hub = self::appConnections();
        $this->changes = new SensitiveChanges(static fn (): \PDO => $hub->get('hub'), $authorizer, $recorder, $clock);
        $this->installations = new PgPolicyInstallations($tx, $this->changes, $authorizer);
        $this->operator = self::context(self::SHOP, ['admin']);
        $this->approver = self::context(self::SHOP, ['approver']);
    }

    public function testADocumentBecomesActiveOnlyThroughItsApprovedChangeAndSupersedesTheActiveOne(): void
    {
        $seeded = $this->installations->active($this->operator);
        self::assertSame(self::$seeded, $seeded['policy_id']);
        self::assertNull($seeded['change_id'], 'seeded before installation existed');
        $buyer = self::context(self::SHOP, ['buyer']);
        self::assertSame(Effect::Deny, $this->policy->decide(new PolicyRequest($buyer, 'READ', 'order', null))->effect);

        $key = IdempotencyKey::of('install-1-1-0-' . bin2hex(random_bytes(8)));
        $proposed = $this->installations->propose($this->operator, '1.1.0', [...self::ADMIN_RULES, self::BUYER_READS_ORDERS], 'Buyers read their orders.', $key);
        self::valid($proposed);
        self::assertSame('proposed', $proposed['status']);
        // JSON objects are unordered and jsonb reorders keys: a replay has the same members, in canonical order.
        self::assertSame(CanonicalJson::encode($proposed), CanonicalJson::encode($this->installations->propose($this->operator, '1.1.0', [...self::ADMIN_RULES, self::BUYER_READS_ORDERS], 'Buyers read their orders.', $key)));
        $id = Id::of(IdType::Policy, $proposed['policy_id']);
        $changeId = Id::of(IdType::Change, $proposed['change_id']);

        $this->expectCode(ErrorCode::PolicyDenied, fn () => $this->installations->activate($this->operator, $id), 'not approved yet');
        $this->changes->validate($this->operator, $changeId, true, 'report://policy-1.1.0');
        $this->expectCode(ErrorCode::PolicyDenied,
            fn () => $this->changes->approve($this->operator, $changeId, ['proposal_digest' => $this->changes->change($this->operator, $changeId)['proposal_digest']]),
            'nobody approves their own change');
        $this->changes->approve($this->approver, $changeId, ['proposal_digest' => $this->changes->change($this->approver, $changeId)['proposal_digest']]);

        $active = $this->installations->activate($this->operator, $id);
        self::valid($active);
        self::assertSame(['active', self::$seeded], [$active['status'], $active['supersedes_policy_id']]);
        self::assertSame('superseded', $this->installations->installation($this->operator, Id::of(IdType::Policy, self::$seeded))['status']);
        self::assertSame('audited', $this->changes->change($this->operator, $changeId)['stage'], 'the change is used up');
        self::assertSame(Effect::Allow, $this->policy->decide(new PolicyRequest($buyer, 'READ', 'order', null))->effect, 'evaluation reads the new document');
        self::assertSame(1, (int) self::$admin->query("SELECT count(*) FROM silokit_policy_documents WHERE active AND silo_id = '" . self::SHOP . "'")->fetchColumn());

        $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->installations->activate($this->operator, $id));
        $this->expectCode(ErrorCode::ValidationFailed,
            fn () => $this->installations->propose($this->operator, '1.0.9', self::ADMIN_RULES, 'Older.', IdempotencyKey::of('older-' . bin2hex(random_bytes(8)))),
            'the version must be above the active one');
    }

    public function testARejectedDocumentNeverActivatesAndAMalformedOneIsNeverProposed(): void
    {
        $proposed = $this->installations->propose($this->operator, '9.0.0', self::ADMIN_RULES, 'Try.', IdempotencyKey::of('reject-me-' . bin2hex(random_bytes(8))));
        $policyId = Id::of(IdType::Policy, $proposed['policy_id']);
        $changeId = Id::of(IdType::Change, $proposed['change_id']);
        // Rejecting decides the change (APPROVE on it): the operator may not, and a refusal changes nothing.
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $this->installations->reject($this->operator, $policyId, 'Not needed.'));
        self::assertSame('proposed', $this->installations->installation($this->operator, $policyId)['status']);
        self::assertSame('proposed', $this->changes->change($this->operator, $changeId)['stage']);
        $rejected = $this->installations->reject($this->approver, $policyId, 'Not needed.');
        self::valid($rejected);
        self::assertSame('rejected', $rejected['status']);
        self::assertSame('rejected', $this->changes->change($this->operator, Id::of(IdType::Change, $proposed['change_id']))['stage']);
        $this->expectCode(ErrorCode::InvalidTransition, fn () => $this->installations->activate($this->operator, Id::of(IdType::Policy, $proposed['policy_id'])));

        $before = (int) self::$admin->query('SELECT count(*) FROM silokit_policy_documents')->fetchColumn();
        $this->expectCode(ErrorCode::ValidationFailed, fn () => $this->installations->propose($this->operator, '9.1.0',
            [['rule_id' => 'bad', 'effect' => 'MAYBE', 'roles' => ['admin'], 'actions' => ['READ'], 'resource_types' => ['policy']]],
            'Malformed.', IdempotencyKey::of('malformed-' . bin2hex(random_bytes(8)))));
        // D71: fields only on READ rules.
        $this->expectCode(ErrorCode::ValidationFailed, fn () => $this->installations->propose($this->operator, '9.2.0',
            [['rule_id' => 'fields-on-update', 'effect' => 'ALLOW', 'roles' => ['admin'], 'actions' => ['READ', 'UPDATE'], 'resource_types' => ['policy'],
                'fields' => ['label']]], 'Malformed.', IdempotencyKey::of('malformed-' . bin2hex(random_bytes(8)))));
        self::assertSame($before, (int) self::$admin->query('SELECT count(*) FROM silokit_policy_documents')->fetchColumn());
        $fielded = $this->installations->propose($this->operator, '9.3.0', [...self::ADMIN_RULES, ['rule_id' => 'runner-fields', 'effect' => 'ALLOW',
            'roles' => ['admin'], 'actions' => ['READ'], 'resource_types' => ['parcel'], 'viewers' => ['runner'], 'fields' => ['label']]],
            'A field rule (D71).', IdempotencyKey::of('fielded-' . bin2hex(random_bytes(8))));
        self::valid($fielded);
        self::assertSame('proposed', $fielded['status']);
    }

    public function testTheDatabaseRefusesEditsAndBackwardMoves(): void
    {
        $proposed = $this->installations->propose($this->operator, '8.0.0', self::ADMIN_RULES, 'Guarded.', IdempotencyKey::of('guard-' . bin2hex(random_bytes(8))));
        foreach (["UPDATE silokit_policy_documents SET document = document || '{\"x\":1}'::jsonb WHERE policy_id = ?",
            "UPDATE silokit_policy_documents SET status = 'superseded', closed_at = now(), activated_at = now() WHERE policy_id = ?"] as $sql) {
            try {
                self::$admin->prepare($sql)->execute([$proposed['policy_id']]);
                self::fail("accepted: {$sql}");
            } catch (\PDOException $e) {
                self::assertSame('23514', $e->getCode(), $e->getMessage());
            }
        }
    }

    private function expectCode(ErrorCode $code, callable $call, string $message = ''): void
    {
        try {
            $call();
            self::fail("Expected {$code->value}. {$message}");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $message . ' ' . $e->getMessage());
        }
    }

    /** @param array<string, mixed> $doc */
    private static function valid(array $doc): void
    {
        $dir = getenv('SILOKIT_CONTRACTS_DIR') ?: \dirname(__DIR__, 2) . '/.contracts';
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', rtrim(str_replace('\\', '/', $dir), '/') . '/');
        $result = $v->validate(json_decode((string) json_encode($doc)), 'https://silokit.local/contracts/schemas/policy/installation.schema.json');
        self::assertTrue($result->isValid(), json_encode($doc));
    }
}
