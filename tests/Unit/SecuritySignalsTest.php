<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\SignalDecision;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Silo\MembershipCheck;
use SiloKit\Core\Silo\MembershipResult;
use SiloKit\Core\Silo\Resolver;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\HubDoubles;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryPolicyStore;
use SiloKit\Core\Tests\Doubles\RecordingSignals;

/** Core tells Sniffer Dog what happens; a block stops the request; Sniffer Dog failing never opens a door. */
final class SecuritySignalsTest extends TestCase
{
    private HubDoubles $hub;
    private RecordingSignals $signals;
    private Id $person;
    private Id $persona;

    protected function setUp(): void
    {
        $this->hub = new HubDoubles();
        $this->signals = new RecordingSignals();
        $this->person = Id::generate(IdType::Person);
        $this->persona = Id::generate(IdType::Persona);
        foreach (['SILO-SHOP-ZA', 'SILO-OTHER-ZA'] as $silo) {
            $this->hub->silos[$silo] = new SiloRecord(SiloId::of($silo), 'active', 'pl');
        }
        $this->hub->placements['pl'] = 'conn';
        $this->hub->memberships["{$this->persona}|SILO-SHOP-ZA"] = new MembershipCheck($this->person, $this->persona, SiloId::of('SILO-SHOP-ZA'), MembershipResult::Member, ['buyer'], new \DateTimeImmutable());
    }

    private function resolve(string $silo, ?string $ip = '198.51.100.7', ?string $device = null, ?string $credentialId = null): void
    {
        (new Resolver($this->hub->membershipDirectory(), $this->hub->servicePrincipalDirectory(), $this->hub->siloRegistry(), $this->hub->placementMap(), new FixedClock(), $this->signals))
            ->resolve(new AuthenticatedRequest(Principal::persona($this->person, $this->persona), Id::generate(IdType::Request), Id::generate(IdType::Correlation),
                new SecurityContext($ip, $device, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $silo, $credentialId));
    }

    public function testEveryCredentialUseIsReportedAndReplayIsUnauthenticated(): void
    {
        $this->resolve('SILO-SHOP-ZA', '198.51.100.7', 'dev-a', 'jti-1');
        self::assertSame(['request - {"ip":"198.51.100.7"}', 'token_used - {"token":"jti-1","ip":"198.51.100.7","device":"dev-a"}'], $this->signals->seen);

        $this->signals->seen = [];
        $this->resolve('SILO-SHOP-ZA', '198.51.100.7', null, 'jti-1');
        self::assertSame(['request - {"ip":"198.51.100.7"}'], $this->signals->seen, 'no device: replay cannot be judged, nothing guessed');

        $this->signals->blockTypes = ['token_used'];
        $calls = $this->hub->calls;
        self::assertSame(ErrorCode::Unauthenticated, $this->code(fn () => $this->resolve('SILO-SHOP-ZA', '203.0.113.9', 'dev-b', 'jti-1')));
        self::assertSame($calls, $this->hub->calls, 'refused before resolution');
        $this->signals->down = true;
        self::assertNull($this->code(fn () => $this->resolve('SILO-SHOP-ZA', '203.0.113.9', 'dev-b', 'jti-1')), 'fails open like rate checks');
    }

    private function code(callable $fn): ?ErrorCode
    {
        try {
            $fn();

            return null;
        } catch (SiloKitException $e) {
            return $e->errorCode;
        }
    }

    public function testRequestsAreRateCheckedAndDeniedAccessIsReported(): void
    {
        $this->resolve('SILO-SHOP-ZA');
        self::assertSame(ErrorCode::SiloAccessDenied, $this->code(fn () => $this->resolve('SILO-OTHER-ZA')));
        self::assertSame([
            'request - {"ip":"198.51.100.7"}',
            'request - {"ip":"198.51.100.7"}',
            'silo_access_denied - {"principal":"' . $this->persona . '","ip":"198.51.100.7"}',
        ], $this->signals->seen);
    }

    public function testABlockVerdictStopsTheRequestBeforeResolution(): void
    {
        $this->signals->answer = SignalDecision::Block;
        $calls = $this->hub->calls;
        self::assertSame(ErrorCode::RateLimited, $this->code(fn () => $this->resolve('SILO-SHOP-ZA')));
        self::assertSame($calls, $this->hub->calls, 'the Hub was never asked');
    }

    public function testSnifferDogFailingNeitherBlocksTheRequestNorOpensADoor(): void
    {
        $this->signals->down = true;
        self::assertNull($this->code(fn () => $this->resolve('SILO-SHOP-ZA')), 'rate checks fail open');
        self::assertSame(ErrorCode::SiloAccessDenied, $this->code(fn () => $this->resolve('SILO-OTHER-ZA')), 'a denial stays a denial');
    }

    public function testPolicyDenialsAreReported(): void
    {
        $authorizer = new Authorizer(new StoredPolicy(new InMemoryPolicyStore()), new AuditRecorder(new InMemoryAuditLog(), new FixedClock()), $this->signals);
        $ctx = Contexts::persona(['admin']);
        self::assertSame(ErrorCode::PolicyDenied, $this->code(fn () => $authorizer->authorize(new PolicyRequest($ctx, 'REFUND', 'escrow', null))));
        self::assertSame(['policy_denied SILO-MY-FAKA-ZA {"principal":"' . $ctx->principal->id() . '"}'], $this->signals->seen);

        $this->signals->down = true;
        self::assertSame(ErrorCode::PolicyDenied, $this->code(fn () => $authorizer->authorize(new PolicyRequest($ctx, 'REFUND', 'escrow', null))));
    }
}
