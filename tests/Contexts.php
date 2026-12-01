<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests;

use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;

/** Builds verified contexts for tests. Production contexts come only from a SiloResolver. */
final class Contexts
{
    /** @param list<string> $roles */
    public static function persona(array $roles, string $silo = 'SILO-MY-FAKA-ZA'): SiloContext
    {
        return self::make(Principal::persona(Id::generate(IdType::Person), Id::generate(IdType::Persona)), $roles, $silo);
    }

    public static function service(Id $servicePrincipalId, string $silo = 'SILO-MY-FAKA-ZA'): SiloContext
    {
        return self::make(Principal::service($servicePrincipalId), [], $silo);
    }

    /** @param list<string> $roles */
    private static function make(Principal $principal, array $roles, string $silo): SiloContext
    {
        return new SiloContext(
            SiloId::of($silo),
            $principal,
            Id::generate(IdType::Request),
            Id::generate(IdType::Correlation),
            new SecurityContext(null, null, AuthenticationAssurance::MultiFactor, RiskLevel::Low),
            $roles,
            'silo_' . strtolower(str_replace('-', '_', $silo)),
            new \DateTimeImmutable(),
        );
    }
}
