<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Silo\MembershipCheck;
use SiloKit\Core\Silo\MembershipDirectory;
use SiloKit\Core\Silo\MembershipResult;
use SiloKit\Core\Silo\ServicePrincipalDirectory;
use SiloKit\Core\Silo\ServicePrincipalGrant;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Silo\SiloRegistry;

/**
 * Hub database adapters (migrations/hub). Read-only queries; the Hub is never written from a Silo
 * request. UNTESTED against PostgreSQL until the integration suite runs.
 */
final class PgHub
{
    /** @var \Closure(): \PDO */
    private readonly \Closure $connect;

    /**
     * @param \PDO|\Closure(): \PDO $hub a connection, or a factory so nothing connects until first use
     *        (boot must not fail while the Hub is briefly down; requests then fail closed)
     */
    public function __construct(\PDO|\Closure $hub)
    {
        $this->connect = $hub instanceof \PDO ? static fn (): \PDO => $hub : $hub;
    }

    public function memberships(): MembershipDirectory
    {
        return new class($this->connect) implements MembershipDirectory {
            public function __construct(private readonly \Closure $hub)
            {
            }

            public function check(Id $personId, Id $personaId, SiloId $siloId, bool $live): ?MembershipCheck
            {
                // Always a live read here; CachedMembershipDirectory provides the F7 window.
                $q = ($this->hub)()->prepare(
                    'SELECT p.silo_id, p.role, p.status AS persona_status, n.status AS person_status
                       FROM silokit_personas p JOIN silokit_persons n ON n.person_id = p.person_id
                      WHERE p.persona_id = :persona AND p.person_id = :person',
                );
                $q->execute(['persona' => $personaId->value, 'person' => $personId->value]);
                $row = $q->fetch();
                if ($row === false) {
                    return null; // this PERSONA doesn't belong to this PERSON
                }

                $result = match (true) {
                    $row['silo_id'] !== $siloId->value => MembershipResult::NotMember,
                    $row['person_status'] === 'suspended', $row['persona_status'] === 'suspended' => MembershipResult::Suspended,
                    $row['person_status'] === 'active' && $row['persona_status'] === 'active' => MembershipResult::Member,
                    default => MembershipResult::NotMember, // invited, revoked, deactivated, erased
                };

                return new MembershipCheck($personId, $personaId, $siloId, $result,
                    $result === MembershipResult::Member ? [$row['role']] : [], new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
            }
        };
    }

    public function servicePrincipals(): ServicePrincipalDirectory
    {
        return new class($this->connect) implements ServicePrincipalDirectory {
            public function __construct(private readonly \Closure $hub)
            {
            }

            public function find(Id $servicePrincipalId): ?ServicePrincipalGrant
            {
                $q = ($this->hub)()->prepare(
                    'SELECT status, silo_id, array_to_json(permitted_actions) AS actions, expires_at
                       FROM silokit_service_principals WHERE service_principal_id = :id',
                );
                $q->execute(['id' => $servicePrincipalId->value]);
                $row = $q->fetch();
                if ($row === false) {
                    return null;
                }

                return new ServicePrincipalGrant(
                    $row['status'],
                    $row['silo_id'] === null ? null : SiloId::of($row['silo_id']),
                    json_decode($row['actions'], true, flags: JSON_THROW_ON_ERROR),
                    $row['expires_at'] === null ? null : new \DateTimeImmutable($row['expires_at']),
                );
            }
        };
    }

    public function silos(): SiloRegistry
    {
        return new class($this->connect) implements SiloRegistry {
            public function __construct(private readonly \Closure $hub)
            {
            }

            public function find(SiloId $siloId): ?SiloRecord
            {
                $q = ($this->hub)()->prepare('SELECT status, placement_ref, registry_version FROM silokit_silos WHERE silo_id = :id');
                $q->execute(['id' => $siloId->value]);
                $row = $q->fetch();

                return $row === false ? null : new SiloRecord($siloId, $row['status'], $row['placement_ref'], (int) $row['registry_version']);
            }
        };
    }
}
