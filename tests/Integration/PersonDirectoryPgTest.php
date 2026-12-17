<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Context\SiloResolver;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Contracts\Identity\AuthRef;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Postgres\PgPersonDirectory;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryPolicyStore;

/**
 * The Hub PERSON directory (adoption track T1.2; rules identity.auth-ref-unique, identity.lookup,
 * idempotency.atomic-completion), in the Hub database as the application role.
 */
final class PersonDirectoryPgTest extends PgTestCase
{
    private const SHOP = 'SILO-DIR-SHOP';
    private const OTHER = 'SILO-DIR-OTHER';

    private static Id $integration;
    private ?SiloContext $next = null;
    private PgPersonDirectory $directory;
    private InMemoryPolicyStore $policies;
    private \PDO $hub;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$integration = Id::generate(IdType::ServicePrincipal);
        $hub = self::appConnections()->get('hub');
        foreach ([self::SHOP, self::OTHER] as $silo) {
            $hub->prepare("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES (:s, 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'main')")
                ->execute(['s' => $silo]);
        }
    }

    protected function setUp(): void
    {
        $this->policies = new InMemoryPolicyStore();
        foreach ([self::SHOP, self::OTHER] as $silo) {
            $this->policies->active[$silo] = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => $silo, 'rules' => [
                ['rule_id' => 'integration', 'effect' => 'ALLOW', 'service_principal_ids' => [self::$integration->value],
                    'actions' => ['READ', 'CREATE', 'UPDATE', 'ERASE'], 'resource_types' => ['person', 'persona']],
                ['rule_id' => 'members', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['READ', 'CREATE'], 'resource_types' => ['person', 'persona']],
            ]]);
        }
        $clock = new FixedClock();
        $recorder = new AuditRecorder(new InMemoryAuditLog(), $clock);
        $connections = self::appConnections();
        $this->hub = $connections->get('hub');
        $resolver = new class($this) implements SiloResolver {
            public function __construct(private readonly PersonDirectoryPgTest $test)
            {
            }

            public function resolve(AuthenticatedRequest $request, bool $requireLiveMembership = false): SiloContext
            {
                return $this->test->resolved($requireLiveMembership);
            }
        };
        $this->directory = new PgPersonDirectory(static fn (): \PDO => $connections->get('hub'), $resolver,
            new Authorizer(new StoredPolicy($this->policies), $recorder), $clock);
        $this->as(self::service(self::SHOP));
    }

    /** @internal the resolver double: hands out the context the test arranged, and insists on a live check */
    public function resolved(bool $live): SiloContext
    {
        self::assertTrue($live, 'directory calls are administrative: live membership');

        return $this->next ?? throw new \LogicException('No context arranged.');
    }

    public function testFirstSignInCreatesOnePersonAndLookupFindsItByExactReference(): void
    {
        $ref = AuthRef::application('shop', 'member-' . bin2hex(random_bytes(4)));
        $key = self::key($ref);
        $person = $this->directory->create($this->request(), 'Thandi', $ref, $key);
        self::valid('identity/person', $person);
        self::assertSame([$ref->toContract()], $person['auth_refs']);

        // JSON objects are unordered and jsonb reorders keys: a replay has the same members, in canonical order.
        self::assertSame(CanonicalJson::encode($person), CanonicalJson::encode($this->directory->create($this->request(), 'Thandi', $ref, $key)), 'a retry replays the first result');
        self::assertSame($person, $this->directory->findByAuthRef($this->request(), $ref));
        self::assertSame($person, $this->directory->get($this->request(), Id::of(IdType::Person, $person['person_id'])), 'getPerson');
        $this->expectCode(ErrorCode::ResourceNotFound, fn () => $this->directory->get($this->request(), Id::generate(IdType::Person)));
        self::assertSame(1, $this->rows('silokit_auth_refs', 'person_id', $person['person_id']));
        self::assertSame(1, $this->rows('silokit_hub_audit_records', "record -> 'resource' ->> 'id'", $person['person_id']), 'audited in the Hub chain, once');

        $this->expectCode(ErrorCode::IdempotencyConflict, fn () => $this->directory->create($this->request(), 'Someone else', $ref, $key));
        $this->expectCode(ErrorCode::ValidationFailed,
            fn () => $this->directory->create($this->request(), 'Thandi', $ref, IdempotencyKey::of('another-key-' . bin2hex(random_bytes(8)))));
        $this->expectCode(ErrorCode::ResourceNotFound,
            fn () => $this->directory->findByAuthRef($this->request(), AuthRef::of($ref->provider, strtoupper($ref->subject))), 'exact match only');
    }

    public function testLinkingAddsASecondSignInOnceAndNeverTakesAnotherPersonsReference(): void
    {
        $ref = AuthRef::application('shop', 'm-' . bin2hex(random_bytes(4)));
        $person = $this->directory->create($this->request(), 'Sipho', $ref, self::key($ref));
        $other = AuthRef::application('shop', 'o-' . bin2hex(random_bytes(4)));
        $this->directory->create($this->request(), 'Other', $other, self::key($other));
        $id = Id::of(IdType::Person, $person['person_id']);

        $google = AuthRef::of('google', 'g-' . bin2hex(random_bytes(4)));
        $linked = $this->directory->linkAuthRef($this->request(), $id, $google, 'Added Google sign-in.', self::key($google, 'link'));
        self::valid('identity/person', $linked);
        self::assertCount(2, $linked['auth_refs']);
        $again = $this->directory->linkAuthRef($this->request(), $id, $google, 'Again.', self::key($google, 'link-again'));
        self::assertSame($linked['auth_refs'], $again['auth_refs'], 'linking a reference the PERSON has changes nothing');
        self::assertSame($person['person_id'], $this->directory->findByAuthRef($this->request(), $google)['person_id']);

        $this->expectCode(ErrorCode::ValidationFailed,
            fn () => $this->directory->linkAuthRef($this->request(), $id, $other, 'Steal.', self::key($other, 'steal')));
    }

    public function testPersonasAreCreatedInTheContextSiloAndListedOnlyThere(): void
    {
        $ref = AuthRef::application('shop', 'p-' . bin2hex(random_bytes(4)));
        $id = Id::of(IdType::Person, $this->directory->create($this->request(), 'Lerato', $ref, self::key($ref))['person_id']);

        $key = self::key($ref, 'persona');
        $persona = $this->directory->createPersona($this->request(), $id, 'buyer', [], $key);
        self::valid('persona/persona', $persona);
        self::assertSame('{}', json_encode($this->directory->createPersona($this->request(), $id, 'buyer', [], $key)['attributes']), 'replayed attributes stay an object');
        $this->as(self::service(self::OTHER));
        $this->directory->createPersona($this->request(), $id, 'seller', ['verified' => true], self::key($ref, 'persona-other'));

        $this->as(self::service(self::SHOP));
        $listed = $this->directory->personas($this->request(), $id);
        self::assertSame([$persona['persona_id']], array_column($listed, 'persona_id'));
        self::assertSame(self::SHOP, $listed[0]['silo_id']);
    }

    public function testOnlyAnAllowedServicePrincipalManagesPersons(): void
    {
        $ref = AuthRef::application('shop', 'u-' . bin2hex(random_bytes(4)));
        $this->as(PgTestCase::context(self::SHOP, ['buyer']));
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $this->directory->create($this->request(), 'Me', $ref, self::key($ref)), 'never the user');
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $this->directory->findByAuthRef($this->request(), $ref));
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $this->directory->get($this->request(), Id::generate(IdType::Person)));

        $this->as(self::service(self::SHOP, Id::generate(IdType::ServicePrincipal)));
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $this->directory->create($this->request(), 'Me', $ref, self::key($ref)), 'deny by default');
        self::assertSame(0, $this->rows('silokit_auth_refs', 'subject', $ref->subject));
    }

    /** Rule localization.preference (D50 L2): set and cleared through the directory, canonical, audited without the value. */
    public function testAPreferredLocaleIsSetAndClearedThroughTheDirectory(): void
    {
        $ref = AuthRef::application('shop', 'l-' . bin2hex(random_bytes(4)));
        $person = $this->directory->create($this->request(), 'Thandi', $ref, self::key($ref));
        self::assertNull($person['preferred_locale'], 'none until chosen');
        $id = Id::of(IdType::Person, $person['person_id']);

        $set = $this->directory->setPreferredLocale($this->request(), $id, 'zu-ZA', self::key($ref, 'locale-zu'));
        self::valid('identity/person', $set);
        self::assertSame('zu-ZA', $set['preferred_locale']);
        self::assertSame(CanonicalJson::encode($set), CanonicalJson::encode($this->directory->setPreferredLocale($this->request(), $id, 'zu-ZA', self::key($ref, 'locale-zu'))),
            'a retry replays');
        $this->expectCode(ErrorCode::IdempotencyConflict, fn () => $this->directory->setPreferredLocale($this->request(), $id, 'af-ZA', self::key($ref, 'locale-zu')));
        self::assertSame('zu-ZA', $this->directory->findByAuthRef($this->request(), $ref)['preferred_locale']);
        $this->as(self::service(self::OTHER));
        self::assertSame('zu-ZA', $this->directory->findByAuthRef($this->request(), $ref)['preferred_locale'], 'one preference, whichever Silo');
        $this->as(self::service(self::SHOP));

        $this->expectCode(ErrorCode::ValidationFailed, fn () => $this->directory->setPreferredLocale($this->request(), $id, 'ZU-za', self::key($ref, 'locale-bad')), 'canonical only');
        $this->expectCode(ErrorCode::ValidationFailed, fn () => $this->directory->setPreferredLocale($this->request(), $id, 'en-US-x-private', self::key($ref, 'locale-bad2')));
        self::assertNull($this->directory->setPreferredLocale($this->request(), $id, null, self::key($ref, 'locale-clear'))['preferred_locale'], 'cleared');

        $audit = $this->hub->prepare("SELECT record::text FROM silokit_hub_audit_records WHERE record -> 'resource' ->> 'id' = :id AND record ->> 'action' = 'UPDATE' ORDER BY sequence");
        $audit->execute(['id' => $id->value]);
        $records = $audit->fetchAll(\PDO::FETCH_COLUMN);
        self::assertCount(2, $records, 'set and clear, each audited once');
        self::assertStringNotContainsString('zu-ZA', implode("\n", $records), 'the audit chain holds whether it is set, not the locale');

        $this->as(PgTestCase::context(self::SHOP, ['buyer']));
        $this->expectCode(ErrorCode::PolicyDenied, fn () => $this->directory->setPreferredLocale($this->request(), $id, 'en-ZA', self::key($ref, 'locale-user')), 'never the user directly');

        try {
            $this->hub->exec("UPDATE silokit_persons SET preferred_locale = 'EN-za' WHERE person_id = '{$id->value}'");
            self::fail('the database accepted a non-canonical locale');
        } catch (\PDOException $e) {
            self::assertStringContainsString('preferred_locale', $e->getMessage());
        }
    }

    /** D68: a directory without Core's erasures (module-auth's) refuses; PersonErasurePgTest covers erasure itself. */
    public function testErasureIsRefusedWhereItIsNotWired(): void
    {
        $ref = AuthRef::application('shop', 'e-' . bin2hex(random_bytes(4)));
        $id = Id::of(IdType::Person, $this->directory->create($this->request(), 'Erase me', $ref, self::key($ref))['person_id']);
        $this->expectCode(ErrorCode::ErasureUnavailable,
            fn () => $this->directory->orderErasure($this->request(), $id, 'plan-1', 'Asked to be forgotten.', self::key($ref, 'erase')));
        self::assertSame('active', $this->directory->findByAuthRef($this->request(), $ref)['status']);
    }

    private function as(SiloContext $context): void
    {
        $this->next = $context;
    }

    private function request(): AuthenticatedRequest
    {
        $c = $this->next;

        return new AuthenticatedRequest($c->principal, $c->requestId, $c->correlationId,
            new SecurityContext(null, null, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $c->siloId->value);
    }

    private static function service(string $silo, ?Id $id = null): SiloContext
    {
        $c = Contexts::service($id ?? self::$integration, $silo);

        return new SiloContext($c->siloId, $c->principal, $c->requestId, $c->correlationId, $c->security, $c->roles, 'silo_main', $c->membershipVerifiedAt);
    }

    /** The integration's key derived from the auth_ref (framework integration §1.3). */
    private static function key(AuthRef $ref, string $purpose = 'sign-in'): IdempotencyKey
    {
        return IdempotencyKey::of(substr(hash('sha256', "{$purpose}|{$ref->provider}|{$ref->subject}"), 0, 40));
    }

    private function rows(string $table, string $column, string $value): int
    {
        $q = $this->hub->prepare("SELECT count(*) FROM {$table} WHERE {$column} = :v");
        $q->execute(['v' => $value]);

        return (int) $q->fetchColumn();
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

    private static function valid(string $schema, array $doc): void
    {
        $dir = getenv('SILOKIT_CONTRACTS_DIR') ?: \dirname(__DIR__, 2) . '/.contracts';
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', rtrim(str_replace('\\', '/', $dir), '/') . '/');
        $result = $v->validate(json_decode((string) json_encode($doc)), "https://silokit.local/contracts/schemas/{$schema}.schema.json");
        self::assertTrue($result->isValid(), json_encode($doc));
    }
}
