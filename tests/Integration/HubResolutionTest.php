<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Core\Postgres\PgHub;
use SiloKit\Core\Silo\Placements;
use SiloKit\Core\Silo\Resolver;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Spec 14.4: invalid PERSONA is denied; cross-Silo access is blocked; service principals stay in scope. */
final class HubResolutionTest extends PgTestCase
{
    public function testResolverAgainstTheHubDatabase(): void
    {
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $hubAdmin = self::connect(self::withDb($dsn, self::$hubDb));
        $person = Id::generate(IdType::Person);
        $member = Id::generate(IdType::Persona);
        $suspended = Id::generate(IdType::Persona);
        $hubAdmin->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES
            ('SILO-HUB-A', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'pl-a'),
            ('SILO-HUB-B', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'pl-b')");
        $hubAdmin->exec("INSERT INTO silokit_persons (person_id, status) VALUES ('{$person}', 'active')");
        $hubAdmin->exec("INSERT INTO silokit_personas (persona_id, person_id, silo_id, role, status) VALUES
            ('{$member}', '{$person}', 'SILO-HUB-A', 'buyer', 'active'),
            ('{$suspended}', '{$person}', 'SILO-HUB-B', 'seller', 'suspended')");

        $hub = new PgHub(self::appConnections()->get('hub'));
        $placements = new class implements Placements {
            public function connectionFor(string $placementRef): ?string
            {
                return ['pl-a' => 'silo_main', 'pl-b' => 'silo_main'][$placementRef] ?? null;
            }
        };
        $resolver = new Resolver($hub->memberships(), $hub->servicePrincipals(), $hub->silos(), $placements, new FixedClock());
        $request = static fn (Id $persona, string $silo): AuthenticatedRequest => new AuthenticatedRequest(
            Principal::persona($person, $persona), Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext(null, null, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $silo);

        self::assertSame(['buyer'], $resolver->resolve($request($member, 'SILO-HUB-A'), requireLiveMembership: true)->roles);
        foreach ([[$member, 'SILO-HUB-B', ErrorCode::SiloAccessDenied], [$suspended, 'SILO-HUB-B', ErrorCode::PersonaInvalid],
            [Id::generate(IdType::Persona), 'SILO-HUB-A', ErrorCode::PersonaInvalid], [$member, 'SILO-NOPE', ErrorCode::SiloAccessDenied]] as [$persona, $silo, $code]) {
            try {
                $resolver->resolve($request($persona, $silo));
                self::fail("Resolved {$persona} in {$silo}.");
            } catch (SiloKitException $e) {
                self::assertSame($code, $e->errorCode);
            }
        }
    }
}
