<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Kernel;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Silo\MembershipCheck;
use SiloKit\Core\Silo\MembershipResult;
use SiloKit\Core\Silo\Resolver;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\HubDoubles;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryPolicyStore;

/**
 * Gate 1 acceptance (spec 18): "A basic application resolves isolated Silos, establishes authorized
 * contexts and enforces Policy." Real Resolver, Authorizer, PolicyEngine and AuditRecorder; only the
 * Hub, policy storage and audit storage are in memory. tests/Integration has the PostgreSQL version.
 */
final class Gate1AcceptanceTest extends TestCase
{
    public function testABasicApplicationIsIsolatedAuthorizedAndAudited(): void
    {
        $clock = new FixedClock();
        $hub = new HubDoubles();
        $policies = new InMemoryPolicyStore();
        $auditLog = new InMemoryAuditLog();
        $person = Id::generate(IdType::Person);
        $buyer = Id::generate(IdType::Persona);

        foreach (['SILO-FAKA-ZA', 'SILO-STOKVEL-ZW', 'SILO-NOPOLICY-ZA'] as $silo) {
            $hub->silos[$silo] = new SiloRecord(SiloId::of($silo), 'active', "pl-{$silo}");
            $hub->placements["pl-{$silo}"] = strtolower($silo);
        }
        $hub->memberships["{$buyer}|SILO-FAKA-ZA"] = new MembershipCheck($person, $buyer, SiloId::of('SILO-FAKA-ZA'), MembershipResult::Member, ['buyer'], $clock->at);
        $hub->memberships["{$buyer}|SILO-NOPOLICY-ZA"] = new MembershipCheck($person, $buyer, SiloId::of('SILO-NOPOLICY-ZA'), MembershipResult::Member, ['buyer'], $clock->at);
        $policies->active['SILO-FAKA-ZA'] = PolicyDocument::fromContract([
            'policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => 'SILO-FAKA-ZA',
            'rules' => [['rule_id' => 'buyer-confirms-own', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['CONFIRM'],
                'resource_types' => ['order'], 'conditions' => [['attribute' => 'is_owner', 'operator' => 'is_true']]]],
        ]);

        $kernel = new Kernel(
            new Resolver($hub->membershipDirectory(), $hub->servicePrincipalDirectory(), $hub->siloRegistry(), $hub->placementMap(), $clock),
            $policies,
            new AuditRecorder($auditLog, $clock),
            new Registry([], '0.1.0', '0.2.0'),
        );
        $request = static fn (string $silo): AuthenticatedRequest => new AuthenticatedRequest(Principal::persona($person, $buyer),
            Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext(null, null, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $silo);
        $denied = function (ErrorCode $code, callable $fn): void {
            try {
                $fn();
                self::fail("Expected {$code->value}.");
            } catch (SiloKitException $e) {
                self::assertSame($code, $e->errorCode);
            }
        };

        // 1. Resolves its Silo to an isolated, verified context.
        $faka = $kernel->context($request('SILO-FAKA-ZA'));
        self::assertSame(['buyer'], $faka->roles);
        self::assertSame('silo-faka-za', $faka->connection);
        self::assertSame('SILO-FAKA-ZA', (string) $kernel->facade('SILO-FAKA-ZA')->requestedSiloId);

        // 2. Cannot reach another Silo.
        $denied(ErrorCode::SiloAccessDenied, fn () => $kernel->context($request('SILO-STOKVEL-ZW')));

        // 3. Policy is enforced: role alone is not enough; ownership is.
        $kernel->authorize($faka, 'CONFIRM', 'order', 'ord_01J00000000000000000000001', ['is_owner' => true], sensitive: true);
        $denied(ErrorCode::PolicyDenied, fn () => $kernel->authorize($faka, 'CONFIRM', 'order', null, ['is_owner' => false]));
        $denied(ErrorCode::PolicyDenied, fn () => $kernel->authorize($faka, 'REFUND', 'escrow'));

        // 4. Missing policy is denied.
        $noPolicy = $kernel->context($request('SILO-NOPOLICY-ZA'));
        $denied(ErrorCode::PolicyDenied, fn () => $kernel->authorize($noPolicy, 'CONFIRM', 'order', null, ['is_owner' => true]));

        // 5. Every decision that matters is in that Silo's own tamper-evident audit stream.
        $records = $auditLog->records(Scope::silo(SiloId::of('SILO-FAKA-ZA')));
        self::assertSame(['CONFIRM:success', 'CONFIRM:denied', 'REFUND:denied'],
            array_map(static fn (array $r): string => "{$r['action']}:{$r['result']}", $records));
        self::assertTrue(AuditChain::verify($records));
        self::assertSame(['no_policy'], array_column($auditLog->records(Scope::silo(SiloId::of('SILO-NOPOLICY-ZA'))), 'reason'));
        self::assertSame([], $auditLog->records(Scope::silo(SiloId::of('SILO-STOKVEL-ZW'))));
    }
}
