<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Lifecycle\ConcurrentChange;
use SiloKit\Core\Lifecycle\HubAudit;
use SiloKit\Core\Lifecycle\SiloAdministration;
use SiloKit\Core\Lifecycle\SiloChange;
use SiloKit\Core\Lifecycle\Tombstone;

/**
 * Hub lifecycle tables (migrations/hub/0002). Every change is one Hub transaction with a
 * compare-and-set on status and registry_version. UNTESTED against PostgreSQL until CI runs.
 */
final class PgSiloAdministration implements SiloAdministration
{
    public function __construct(private readonly \PDO $hub, private readonly Clock $clock)
    {
    }

    public function register(SiloId $siloId, string $kind, string $country, string $timezone, string $placementRef, Id $ownerPersonId, Id $ownerPersonaId): void
    {
        $this->inTransaction(function () use ($siloId, $kind, $country, $timezone, $placementRef, $ownerPersonId, $ownerPersonaId): void {
            $this->hub->prepare("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref)
                VALUES (:silo, :kind, 'provisioning', :country, :tz, :placement)")
                ->execute(['silo' => $siloId->value, 'kind' => $kind, 'country' => $country, 'tz' => $timezone, 'placement' => $placementRef]);
            $this->hub->prepare("INSERT INTO silokit_personas (persona_id, person_id, silo_id, role, status) VALUES (:persona, :person, :silo, 'owner', 'active')")
                ->execute(['persona' => $ownerPersonaId->value, 'person' => $ownerPersonId->value, 'silo' => $siloId->value]);
        });
    }

    public function apply(SiloChange $change): void
    {
        $this->inTransaction(function () use ($change): void {
            $u = $this->hub->prepare('UPDATE silokit_silos SET status = :to, registry_version = registry_version + 1, updated_at = now()
                WHERE silo_id = :silo AND status = :from AND registry_version = :version');
            $u->execute(['to' => $change->to, 'silo' => $change->siloId->value, 'from' => $change->from, 'version' => $change->expectedVersion]);
            if ($u->rowCount() !== 1) {
                throw new ConcurrentChange('Silo status or version changed.');
            }
            if ($change->controlEntryId !== null) {
                $this->hub->prepare('INSERT INTO silokit_control_entries (control_entry_id, silo_id, action, from_status, to_status, reason, actor_ref)
                    VALUES (:id, :silo, :action, :from, :to, :reason, :actor)')->execute([
                    'id' => $change->controlEntryId->value, 'silo' => $change->siloId->value, 'action' => $change->action,
                    'from' => $change->from, 'to' => $change->to, 'reason' => $change->reason, 'actor' => $change->actorRef,
                ]);
            }
            if (($t = $change->tombstone) !== null) {
                $this->hub->prepare('INSERT INTO silokit_tombstones (tombstone_id, silo_id, subject_type, subject_ref, instruction, retention_plan_ref, recorded_at, audit_id)
                    VALUES (:id, :silo, :type, :ref, :instruction, :plan, :at, :audit)')->execute([
                    'id' => $t->tombstoneId->value, 'silo' => $t->siloId->value, 'type' => $t->subjectType, 'ref' => $t->subjectRef,
                    'instruction' => $t->instruction, 'plan' => $t->retentionPlanRef, 'at' => $t->recordedAt->format(\DATE_RFC3339_EXTENDED), 'audit' => $t->auditId,
                ]);
            }
            HubAudit::record($change, new PgHubAuditLog($this->hub), $this->clock);
            foreach ($change->events as $event) {
                $this->hub->prepare('INSERT INTO silokit_hub_outbox (event_id, event) VALUES (:id, :event::jsonb)')->execute([
                    'id' => $event->eventId->value,
                    'event' => json_encode($event->toContract(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                ]);
            }
        });
    }

    public function tombstones(SiloId $siloId): array
    {
        $q = $this->hub->prepare('SELECT * FROM silokit_tombstones WHERE silo_id = :silo ORDER BY recorded_at, tombstone_id');
        $q->execute(['silo' => $siloId->value]);

        return array_map(static fn (array $r): Tombstone => new Tombstone(
            Id::of(\SiloKit\Contracts\Identifier\IdType::Tombstone, $r['tombstone_id']), $siloId, $r['subject_type'], $r['subject_ref'],
            $r['instruction'], $r['retention_plan_ref'], new \DateTimeImmutable($r['recorded_at']),
            $r['applied_at'] === null ? null : new \DateTimeImmutable($r['applied_at']), $r['audit_id'],
        ), $q->fetchAll());
    }

    public function markApplied(Id $tombstoneId, \DateTimeImmutable $at): void
    {
        $this->hub->prepare('UPDATE silokit_tombstones SET applied_at = :at WHERE tombstone_id = :id AND applied_at IS NULL')
            ->execute(['at' => $at->format(\DATE_RFC3339_EXTENDED), 'id' => $tombstoneId->value]);
    }

    public function recordWorkflow(Id $operationId, string $type, SiloId $siloId, string $status, array $steps, Id $correlationId): void
    {
        $this->hub->prepare('INSERT INTO silokit_workflows (operation_id, type, silo_id, status, steps, correlation_id)
            VALUES (:id, :type, :silo, :status, :steps::jsonb, :cor)
            ON CONFLICT (operation_id) DO UPDATE SET status = EXCLUDED.status, steps = EXCLUDED.steps, updated_at = now()')->execute([
            'id' => $operationId->value, 'type' => $type, 'silo' => $siloId->value, 'status' => $status,
            'steps' => json_encode($steps, JSON_THROW_ON_ERROR), 'cor' => $correlationId->value,
        ]);
    }

    public function hasLegalHold(SiloId $siloId): bool
    {
        $q = $this->hub->prepare('SELECT 1 FROM silokit_legal_holds WHERE silo_id = :silo AND released_at IS NULL LIMIT 1');
        $q->execute(['silo' => $siloId->value]);

        return $q->fetchColumn() !== false;
    }

    private function inTransaction(callable $work): void
    {
        $this->hub->beginTransaction();
        try {
            $work();
            $this->hub->commit();
        } catch (\Throwable $e) {
            $this->hub->rollBack();
            throw $e;
        }
    }
}
