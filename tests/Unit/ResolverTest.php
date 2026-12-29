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
use SiloKit\Core\Silo\CachedMembershipDirectory;
use SiloKit\Core\Silo\MembershipCheck;
use SiloKit\Core\Silo\MembershipResult;
use SiloKit\Core\Silo\Resolver;
use SiloKit\Core\Silo\ServicePrincipalGrant;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\HubDoubles;

final class ResolverTest extends TestCase
{
    private const FAKA = 'SILO-MY-FAKA-ZA';
    private const OTHER = 'SILO-OTHER-ZA';

    private HubDoubles $hub;
    private FixedClock $clock;
    private Id $person;
    private Id $persona;

    protected function setUp(): void
    {
        $this->hub = new HubDoubles();
        $this->clock = new FixedClock();
        $this->person = Id::generate(IdType::Person);
        $this->persona = Id::generate(IdType::Persona);
        foreach ([self::FAKA => 'active', self::OTHER => 'active'] as $silo => $status) {
            $this->hub->silos[$silo] = new SiloRecord(SiloId::of($silo), $status, "pl-{$silo}");
            $this->hub->placements["pl-{$silo}"] = 'silo_' . strtolower($silo);
        }
        $this->member(self::FAKA, MembershipResult::Member, ['buyer']);
    }

    private function member(string $silo, MembershipResult $result, array $roles = []): void
    {
        $this->hub->memberships["{$this->persona}|{$silo}"] = new MembershipCheck(
            $this->person, $this->persona, SiloId::of($silo), $result, $roles, $this->clock->at);
    }

    private function resolver(bool $cached = false): Resolver
    {
        $memberships = $this->hub->membershipDirectory();
        if ($cached) {
            $memberships = new CachedMembershipDirectory($memberships, $this->clock);
        }

        return new Resolver($memberships, $this->hub->servicePrincipalDirectory(), $this->hub->siloRegistry(), $this->hub->placementMap(), $this->clock);
    }

    private function request(?string $silo, ?Principal $principal = null): AuthenticatedRequest
    {
        return new AuthenticatedRequest($principal ?? Principal::persona($this->person, $this->persona),
            Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext('198.51.100.7', null, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $silo);
    }

    private function expectCode(ErrorCode $code, callable $fn): void
    {
        try {
            $fn();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());
        }
    }

    public function testMemberGetsAnImmutableVerifiedContextWithHubRoles(): void
    {
        $context = $this->resolver()->resolve($this->request(self::FAKA));
        self::assertSame(self::FAKA, $context->siloId->value);
        self::assertSame(['buyer'], $context->roles);
        self::assertSame('silo_silo-my-faka-za', $context->connection);
        self::assertTrue($context->principal->personaId->equals($this->persona));
    }

    public function testCrossSiloAccessIsBlockedWithoutRevealingAnything(): void
    {
        $r = $this->resolver();
        // Not a member of an existing Silo, of a missing Silo, and of a suspended Silo: all identical.
        $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request(self::OTHER)));
        $this->member('SILO-GHOST-ZA', MembershipResult::NotMember);
        $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request('SILO-GHOST-ZA')));
        $this->hub->silos[self::OTHER] = new SiloRecord(SiloId::of(self::OTHER), 'suspended', 'pl-' . self::OTHER);
        $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request(self::OTHER)));
        foreach ([null, '', 'silo-lower', "SILO-MY-FAKA-ZA\n", 'SILO-MY-FAKA-ZA OR 1=1'] as $bad) {
            $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request($bad)));
        }
    }

    public function testMemberSeesSiloStatusAndConfigurationProblems(): void
    {
        $r = $this->resolver();
        foreach (['suspended' => ErrorCode::SiloSuspended, 'migrating' => ErrorCode::SiloContextUnverified,
            'deleting' => ErrorCode::SiloAccessDenied, 'provisioning' => ErrorCode::SiloAccessDenied] as $status => $code) {
            $this->hub->silos[self::FAKA] = new SiloRecord(SiloId::of(self::FAKA), $status, 'pl-' . self::FAKA);
            $this->expectCode($code, fn () => $r->resolve($this->request(self::FAKA)));
        }
        $this->hub->silos[self::FAKA] = new SiloRecord(SiloId::of(self::FAKA), 'active', 'pl-unknown');
        $this->expectCode(ErrorCode::SiloContextUnverified, fn () => $r->resolve($this->request(self::FAKA)));
    }

    public function testInvalidPersonaAndHubFailuresFailClosed(): void
    {
        $r = $this->resolver();
        $this->member(self::FAKA, MembershipResult::Suspended);
        $this->expectCode(ErrorCode::PersonaInvalid, fn () => $r->resolve($this->request(self::FAKA)));
        $this->member(self::FAKA, MembershipResult::Unverifiable);
        $this->expectCode(ErrorCode::MembershipUnverifiable, fn () => $r->resolve($this->request(self::FAKA)));

        $stranger = Principal::persona(Id::generate(IdType::Person), Id::generate(IdType::Persona));
        $this->expectCode(ErrorCode::PersonaInvalid, fn () => $r->resolve($this->request(self::FAKA, $stranger)));

        // The Hub answering about someone else must never be trusted.
        $this->hub->memberships["{$this->persona}|" . self::FAKA] = new MembershipCheck(
            Id::generate(IdType::Person), $this->persona, SiloId::of(self::FAKA), MembershipResult::Member, ['admin'], $this->clock->at);
        $this->expectCode(ErrorCode::SiloContextUnverified, fn () => $r->resolve($this->request(self::FAKA)));

        $this->hub->down = true;
        $this->expectCode(ErrorCode::MembershipUnverifiable, fn () => $r->resolve($this->request(self::FAKA)));
    }

    public function testServicePrincipalsActOnlyInTheirOneSilo(): void
    {
        $r = $this->resolver();
        $worker = Id::generate(IdType::ServicePrincipal);
        $grant = fn (string $status, ?string $silo, ?string $expires = null) => $this->hub->servicePrincipals[$worker->value]
            = new ServicePrincipalGrant($status, $silo === null ? null : SiloId::of($silo), ['PUBLISH'], $expires === null ? null : new \DateTimeImmutable($expires));
        $as = Principal::service($worker);

        $grant('active', self::FAKA);
        self::assertSame(['PUBLISH'], $r->resolve($this->request(self::FAKA, $as))->roles);
        $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request(self::OTHER, $as)));

        $grant('active', null);
        $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request(self::FAKA, $as)));
        $grant('revoked', self::FAKA);
        $this->expectCode(ErrorCode::Unauthenticated, fn () => $r->resolve($this->request(self::FAKA, $as)));
        $grant('active', self::FAKA, '2026-12-01T10:00:00Z');
        $this->expectCode(ErrorCode::Unauthenticated, fn () => $r->resolve($this->request(self::FAKA, $as)));
        $this->expectCode(ErrorCode::Unauthenticated, fn () => $r->resolve($this->request(self::FAKA, Principal::service(Id::generate(IdType::ServicePrincipal)))));
    }

    public function testRevocationWindowIsAtMostSixtySecondsAndZeroForLiveChecks(): void
    {
        $r = $this->resolver(cached: true);
        $r->resolve($this->request(self::FAKA));
        $this->member(self::FAKA, MembershipResult::NotMember); // revoked at the Hub

        $this->clock->advance(60);
        $r->resolve($this->request(self::FAKA)); // within the documented window for non-money reads
        $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request(self::FAKA), requireLiveMembership: true));

        $this->member(self::FAKA, MembershipResult::Member, ['buyer']);
        $r->resolve($this->request(self::FAKA)); // re-cached
        $this->member(self::FAKA, MembershipResult::NotMember);
        $this->clock->advance(61);
        $this->expectCode(ErrorCode::SiloAccessDenied, fn () => $r->resolve($this->request(self::FAKA)));
    }

    public function testAnAgentsRequestResolvesToAContextCarryingItsDelegation(): void
    {
        $d = new \SiloKit\Contracts\Policy\PolicyDelegation(Id::generate(IdType::AgentClient), Id::generate(IdType::Delegation),
            \SiloKit\Contracts\Authentication\AgentClientStatus::Verified, ['shop:orders.read'], [['action' => 'READ', 'resource_type' => 'order']]);
        $security = (new SecurityContext('198.51.100.7', null, AuthenticationAssurance::MultiFactor, RiskLevel::Low))->withAgent($d->agentClientId, $d->delegationId);
        $context = $this->resolver()->resolve(new AuthenticatedRequest(Principal::persona($this->person, $this->persona), Id::generate(IdType::Request),
            Id::generate(IdType::Correlation), $security, self::FAKA, null, $d));
        self::assertSame($d, $context->delegation);
        self::assertSame(['buyer'], $context->roles, "the person's own roles here");
        $this->expectException(\SiloKit\Contracts\Error\ContractViolation::class); // an agent's security without its delegation never resolves
        $this->resolver()->resolve(new AuthenticatedRequest(Principal::persona($this->person, $this->persona), Id::generate(IdType::Request),
            Id::generate(IdType::Correlation), $security, self::FAKA));
    }
}
