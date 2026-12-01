<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Silo\MembershipCheck;
use SiloKit\Core\Silo\MembershipDirectory;
use SiloKit\Core\Silo\Placements;
use SiloKit\Core\Silo\ServicePrincipalDirectory;
use SiloKit\Core\Silo\ServicePrincipalGrant;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Silo\SiloRegistry;

/** One in-memory "Hub" for resolver tests, exposed through one adapter per port. */
final class HubDoubles
{
    /** @var array<string, MembershipCheck|null> keyed "personaId|siloId" */
    public array $memberships = [];
    /** @var array<string, ServicePrincipalGrant> */
    public array $servicePrincipals = [];
    /** @var array<string, SiloRecord> */
    public array $silos = [];
    /** @var array<string, string> */
    public array $placements = [];
    public bool $down = false;
    public int $calls = 0;

    public function membershipDirectory(): MembershipDirectory
    {
        return new class($this) implements MembershipDirectory {
            public function __construct(private readonly HubDoubles $hub)
            {
            }

            public function check(Id $personId, Id $personaId, SiloId $siloId, bool $live): ?MembershipCheck
            {
                ++$this->hub->calls;
                if ($this->hub->down) {
                    throw new \RuntimeException('hub unreachable');
                }

                $known = $this->hub->memberships["{$personaId}|{$siloId}"] ?? null;
                if ($known !== null) {
                    return $known;
                }
                // Like the real Hub: a PERSONA that exists but isn't in this Silo is "not_member";
                // null only when the PERSONA is unknown for this PERSON.
                foreach ($this->hub->memberships as $check) {
                    if ($check->personaId->equals($personaId) && $check->personId->equals($personId)) {
                        return new MembershipCheck($personId, $personaId, $siloId, \SiloKit\Core\Silo\MembershipResult::NotMember, [], new \DateTimeImmutable());
                    }
                }

                return null;
            }
        };
    }

    public function servicePrincipalDirectory(): ServicePrincipalDirectory
    {
        return new class($this) implements ServicePrincipalDirectory {
            public function __construct(private readonly HubDoubles $hub)
            {
            }

            public function find(Id $servicePrincipalId): ?ServicePrincipalGrant
            {
                return $this->hub->servicePrincipals[$servicePrincipalId->value] ?? null;
            }
        };
    }

    public function siloRegistry(): SiloRegistry
    {
        return new class($this) implements SiloRegistry {
            public function __construct(private readonly HubDoubles $hub)
            {
            }

            public function find(SiloId $siloId): ?SiloRecord
            {
                return $this->hub->silos[$siloId->value] ?? null;
            }
        };
    }

    public function placementMap(): Placements
    {
        return new class($this) implements Placements {
            public function __construct(private readonly HubDoubles $hub)
            {
            }

            public function connectionFor(string $placementRef): ?string
            {
                return $this->hub->placements[$placementRef] ?? null;
            }
        };
    }
}
