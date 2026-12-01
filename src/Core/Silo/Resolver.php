<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Context\SiloResolver;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Time\Clock;

/**
 * Spec 3.3 steps 2–5. Fails closed. Order matters: membership is checked before the Silo's own
 * status, so a caller who isn't a member learns nothing about whether a Silo exists or is suspended.
 * Silo Policy (step 6) is evaluated afterwards, per operation, by the Authorizer.
 */
final class Resolver implements SiloResolver
{
    public function __construct(
        private readonly MembershipDirectory $memberships,
        private readonly ServicePrincipalDirectory $servicePrincipals,
        private readonly SiloRegistry $silos,
        private readonly Placements $placements,
        private readonly Clock $clock,
    ) {
    }

    public function resolve(AuthenticatedRequest $request, bool $requireLiveMembership = false): SiloContext
    {
        $siloId = $this->requestedSilo($request->requestedSiloId);
        $principal = $request->principal;

        if ($principal->isService()) {
            [$roles, $verifiedAt] = $this->servicePrincipal($request, $siloId);
        } else {
            [$roles, $verifiedAt] = $this->persona($request, $siloId, $requireLiveMembership);
        }

        $silo = $this->silos->find($siloId);
        match ($silo?->status) {
            'active' => null,
            'suspended' => throw new SiloKitException(ErrorCode::SiloSuspended, 'Silo is suspended.'),
            'migrating' => throw new SiloKitException(ErrorCode::SiloContextUnverified, 'Silo is migrating.'),
            default => throw self::denied(), // unknown, provisioning, deleting, deleted
        };

        $connection = $this->placements->connectionFor($silo->placementRef);
        if ($connection === null || $connection === '') {
            throw new SiloKitException(ErrorCode::SiloContextUnverified, 'No connection is configured for this Silo.');
        }

        return new SiloContext($siloId, $principal, $request->requestId, $request->correlationId,
            $request->security, $roles, $connection, $verifiedAt);
    }

    private function requestedSilo(?string $requested): SiloId
    {
        try {
            return SiloId::of((string) $requested);
        } catch (ContractViolation) {
            throw self::denied();
        }
    }

    /** @return array{list<string>, \DateTimeImmutable} */
    private function persona(AuthenticatedRequest $request, SiloId $siloId, bool $live): array
    {
        $p = $request->principal;
        try {
            $check = $this->memberships->check($p->personId, $p->personaId, $siloId, $live);
        } catch (\Throwable $e) {
            throw new SiloKitException(ErrorCode::MembershipUnverifiable, 'Hub membership cannot be verified.', $e);
        }

        if ($check === null) {
            throw new SiloKitException(ErrorCode::PersonaInvalid, 'PERSONA is unknown for this PERSON.');
        }
        if (!$check->personId->equals($p->personId) || !$check->personaId->equals($p->personaId) || !$check->siloId->equals($siloId)) {
            throw new SiloKitException(ErrorCode::SiloContextUnverified, 'Hub answered for a different subject.');
        }

        return match ($check->result) {
            MembershipResult::Member => [$check->roles, $check->verifiedAt],
            MembershipResult::Unverifiable => throw new SiloKitException(ErrorCode::MembershipUnverifiable, 'Hub membership cannot be verified.'),
            MembershipResult::Suspended => throw new SiloKitException(ErrorCode::PersonaInvalid, 'PERSONA is suspended in this Silo.'),
            MembershipResult::NotMember => throw self::denied(),
        };
    }

    /** @return array{list<string>, \DateTimeImmutable} */
    private function servicePrincipal(AuthenticatedRequest $request, SiloId $siloId): array
    {
        try {
            $grant = $this->servicePrincipals->find($request->principal->servicePrincipalId);
        } catch (\Throwable $e) {
            throw new SiloKitException(ErrorCode::MembershipUnverifiable, 'Service principal cannot be verified.', $e);
        }
        $now = $this->clock->now()->value;

        if ($grant === null || $grant->status !== 'active' || ($grant->expiresAt !== null && $grant->expiresAt <= $now)) {
            throw new SiloKitException(ErrorCode::Unauthenticated, 'Service principal is unknown, revoked or expired.');
        }
        if ($grant->siloScope === null || !$grant->siloScope->equals($siloId)) {
            throw self::denied();
        }

        return [$grant->permittedActions, $now];
    }

    private static function denied(): SiloKitException
    {
        return new SiloKitException(ErrorCode::SiloAccessDenied, 'Requested Silo is not available.');
    }
}
