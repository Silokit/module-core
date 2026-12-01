<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Lifecycle\ConcurrentChange;
use SiloKit\Core\Lifecycle\HubAudit;
use SiloKit\Core\Lifecycle\SiloAdministration;
use SiloKit\Core\Lifecycle\SiloChange;
use SiloKit\Core\Lifecycle\Tombstone;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Silo\SiloRegistry;

/** Test double for the Hub's lifecycle tables. */
final class InMemoryHubAdmin implements SiloAdministration
{
    /** @var array<string, SiloRecord> */
    public array $silos = [];
    /** @var list<SiloChange> */
    public array $changes = [];
    /** @var array<string, Tombstone> */
    public array $tombstones = [];
    /** @var list<array{type: string, status: string, steps: list<array<string, string>>}> */
    public array $workflows = [];
    /** @var array<string, true> */
    public array $legalHolds = [];
    /** @var (callable(): void)|null runs just before apply(), to simulate a concurrent writer */
    public $beforeApply = null;
    public InMemoryAuditLog $hubAudit;

    public function __construct()
    {
        $this->hubAudit = new InMemoryAuditLog();
    }

    public function register(SiloId $siloId, string $kind, string $country, string $timezone, string $placementRef, Id $ownerPersonId, Id $ownerPersonaId): void
    {
        if (isset($this->silos[$siloId->value])) {
            throw new \RuntimeException('Silo id taken.');
        }
        $this->silos[$siloId->value] = new SiloRecord($siloId, 'provisioning', $placementRef, 1);
    }

    public function apply(SiloChange $change): void
    {
        if ($this->beforeApply !== null) {
            ($this->beforeApply)();
            $this->beforeApply = null;
        }
        $current = $this->silos[$change->siloId->value] ?? null;
        if ($current === null || $current->status !== $change->from || $current->registryVersion !== $change->expectedVersion) {
            throw new ConcurrentChange();
        }
        HubAudit::record($change, $this->hubAudit, new FixedClock());
        $this->silos[$change->siloId->value] = new SiloRecord($change->siloId, $change->to, $current->placementRef, $current->registryVersion + 1);
        if ($change->tombstone !== null) {
            $this->tombstones[$change->tombstone->tombstoneId->value] = $change->tombstone;
        }
        $this->changes[] = $change;
    }

    public function tombstones(SiloId $siloId): array
    {
        return array_values(array_filter($this->tombstones, static fn (Tombstone $t): bool => $t->siloId->equals($siloId)));
    }

    public function markApplied(Id $tombstoneId, \DateTimeImmutable $at): void
    {
        $t = $this->tombstones[$tombstoneId->value];
        $this->tombstones[$tombstoneId->value] = new Tombstone($t->tombstoneId, $t->siloId, $t->subjectType, $t->subjectRef,
            $t->instruction, $t->retentionPlanRef, $t->recordedAt, $at, $t->auditId);
    }

    public function recordWorkflow(Id $operationId, string $type, SiloId $siloId, string $status, array $steps, Id $correlationId): void
    {
        $this->workflows[$operationId->value] = ['type' => $type, 'status' => $status, 'steps' => $steps];
    }

    public function hasLegalHold(SiloId $siloId): bool
    {
        return isset($this->legalHolds[$siloId->value]);
    }

    public function registry(): SiloRegistry
    {
        return new class($this) implements SiloRegistry {
            public function __construct(private readonly InMemoryHubAdmin $hub)
            {
            }

            public function find(SiloId $siloId): ?SiloRecord
            {
                return $this->hub->silos[$siloId->value] ?? null;
            }
        };
    }
}
