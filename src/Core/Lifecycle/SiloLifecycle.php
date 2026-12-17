<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Lifecycle\Machines;
use SiloKit\Contracts\Lifecycle\StateMachine;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Module\ModuleClass;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Core\Silo\SiloRegistry;

/**
 * Silo lifecycle (spec 3.6, 9.2, 9.3; contracts silo lifecycle, F5). Every operation is performed by a
 * platform operator whose context is in the platform-owned Silo, authorized there on resource type
 * "silo" with live membership. The operator never gets a context inside the target Silo.
 */
final class SiloLifecycle
{
    private readonly StateMachine $machine;

    public function __construct(
        private readonly SiloAdministration $hub,
        private readonly SiloRegistry $registry,
        private readonly SiloStorage $storage,
        private readonly Authorizer $authorizer,
        private readonly Registry $modules,
        private readonly Clock $clock,
        private readonly ?FinancialPosition $finances = null,
        /** D68: re-applies a restored Silo's person_data tombstones through the erasers. */
        private readonly ?\SiloKit\Core\Identity\PersonErasures $erasures = null,
    ) {
        $this->machine = Machines::get('silo');
    }

    /** Hub register → Silo schema → activate, as a recorded, recoverable workflow. */
    public function provision(SiloContext $operator, SiloId $siloId, string $country, string $timezone, Id $ownerPersonId, string $placementRef): void
    {
        $this->authorize($operator, 'CREATE', $siloId);
        if (preg_match('/^[A-Z]{2}$/D', $country) !== 1) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'Country must be ISO 3166-1 alpha-2.');
        }
        $operation = Id::generate(IdType::Operation);
        $steps = [['name' => 'register', 'target' => 'hub', 'status' => 'pending'], ['name' => 'prepare_schema', 'target' => 'silo', 'status' => 'pending'],
            ['name' => 'activate', 'target' => 'hub', 'status' => 'pending']];
        // By reference: each record must carry the steps as they are now, not as they were at creation.
        $record = function (string $status) use ($operation, $siloId, &$steps, $operator): void {
            $this->hub->recordWorkflow($operation, 'provision', $siloId, $status, $steps, $operator->correlationId);
        };

        $record('running');
        $this->hub->register($siloId, 'tenant', $country, $timezone, $placementRef, $ownerPersonId, Id::generate(IdType::Persona));
        $steps[0]['status'] = 'done';
        $record('running');

        try {
            $this->storage->prepare($siloId, $placementRef);
        } catch (\Throwable $e) {
            $steps[1]['status'] = 'failed';
            $this->transition($operator, $siloId, 'provisioning', 'provisioning_failed', 'failed', 'CREATE', 'schema preparation failed', [], null);
            $record('needs_attention');

            throw new SiloKitException(ErrorCode::InternalError, 'Silo provisioning failed and needs attention.', $e);
        }
        $steps[1]['status'] = 'done';

        $this->transition($operator, $siloId, 'provisioning', 'active', 'provisioned', 'CREATE', 'provisioned', [],
            ['SiloProvisioned', ['silo_id' => $siloId->value]]);
        $steps[2]['status'] = 'done';
        $record('completed');
    }

    public function suspend(SiloContext $operator, SiloId $siloId, string $reason): Id
    {
        return $this->control($operator, $siloId, 'active', 'suspended', 'suspend', 'SUSPEND', 'SiloSuspended', $reason);
    }

    public function reactivate(SiloContext $operator, SiloId $siloId, string $reason): Id
    {
        return $this->control($operator, $siloId, 'suspended', 'active', 'reactivate', 'REACTIVATE', 'SiloReactivated', $reason);
    }

    /**
     * Orders deletion (F5): checks every precondition, writes a durable tombstone in the Hub, and moves
     * the Silo to `deleting`, which takes it out of service immediately. Erasure follows in applyDeletion().
     */
    public function orderDeletion(SiloContext $operator, SiloId $siloId, string $reason, string $retentionPlanRef): Tombstone
    {
        $this->authorize($operator, 'DELETE', $siloId);
        self::requireReason($reason);
        $record = $this->record($siloId);
        $current = $record->status;
        $transition = $this->machine->require($current, 'deleting', 'deletion_authorized');

        $tombstone = new Tombstone(Id::generate(IdType::Tombstone), $siloId, 'silo', $siloId->value, 'erase', $retentionPlanRef,
            $this->clock->now()->value, null, Id::generate(IdType::Audit)->value);
        Guards::enforce($transition, [
            'no_unsettled_funds' => fn (): bool => !$this->financial($siloId, 'funds'),
            'no_open_disputes' => fn (): bool => !$this->financial($siloId, 'disputes'),
            'no_legal_holds' => fn (): bool => !$this->hub->hasLegalHold($siloId),
            'retention_plan' => trim($retentionPlanRef) !== '',
            // Durable because apply() commits it in the same Hub transaction as the status change.
            'tombstone_durable' => true,
        ]);

        $this->apply(new SiloChange($siloId, $record->registryVersion, $current, 'deleting', Id::generate(IdType::ControlEntry), 'DELETE', $reason,
            $operator->principal->id()->value, $tombstone, [$this->event($operator, $siloId, $record->registryVersion + 1, 'SiloDeletionOrdered',
                ['silo_id' => $siloId->value, 'tombstone_id' => $tombstone->tombstoneId->value])], $operator));

        return $tombstone;
    }

    /** Carries out the Silo's tombstones and moves it to `deleted`. Safe to repeat. */
    public function applyDeletion(SiloContext $operator, SiloId $siloId): void
    {
        $this->authorize($operator, 'DELETE', $siloId);
        $record = $this->record($siloId);
        if ($record->status === 'deleted') {
            return;
        }
        $this->machine->require($record->status, 'deleted', 'deletion_applied');
        $this->applyTombstones($operator, $siloId, $record->placementRef);
        $this->transition($operator, $siloId, 'deleting', 'deleted', 'deletion_applied', 'DELETE', 'deletion applied', [], null);
    }

    /**
     * Spec 9.3: before a restored Silo is made available, re-apply every tombstone recorded for it, so
     * a backup can't bring erased data back. Call this as the last restore step, before reopening.
     *
     * @return int tombstones re-applied
     */
    public function reapplyAfterRestore(SiloContext $operator, SiloId $siloId): int
    {
        $this->authorize($operator, 'RESTORE', $siloId);
        return $this->applyTombstones($operator, $siloId, $this->record($siloId)->placementRef, force: true);
    }

    /**
     * Takes an active Silo out of service for a restore (contract cutover: active -> migrating).
     * A suspended Silo stays suspended and closed. Returns whether a cutover was started.
     */
    public function beginRestore(SiloContext $operator, SiloId $siloId, string $reason): bool
    {
        $this->authorize($operator, 'RESTORE', $siloId);
        self::requireReason($reason);
        $status = $this->record($siloId)->status;
        if ($status === 'suspended') {
            return false;
        }
        $this->transition($operator, $siloId, 'active', 'migrating', 'migration_cutover_started', 'RESTORE', $reason, [], null, Id::generate(IdType::ControlEntry));

        return true;
    }

    /** The authority to restore a Silo, also needed to resume its money after a restore. */
    public function authorizeRecovery(SiloContext $operator, SiloId $siloId): void
    {
        $this->authorize($operator, 'RESTORE', $siloId);
    }

    /** Reopens a restored Silo (migrating -> active) only with one writable primary and reconciled checks. */
    public function finishRestore(SiloContext $operator, SiloId $siloId, bool $singleWritablePrimary, bool $reconciled): void
    {
        $this->authorize($operator, 'RESTORE', $siloId);
        $this->transition($operator, $siloId, 'migrating', 'active', 'migration_finished_or_rolled_back', 'RESTORE', 'restore verified',
            ['single_writable_primary' => $singleWritablePrimary, 'reconciled' => $reconciled], null, Id::generate(IdType::ControlEntry));
    }

    private function applyTombstones(SiloContext $operator, SiloId $siloId, string $placementRef, bool $force = false): int
    {
        $applied = 0;
        $tombstones = $this->hub->tombstones($siloId);
        $siloErased = array_filter($tombstones, static fn (Tombstone $t): bool => $t->subjectType === 'silo' && $t->instruction === 'erase') !== [];
        $people = false;
        foreach ($tombstones as $tombstone) {
            if ($tombstone->subjectType === 'person_data') {
                // A Silo-wide erase takes the PERSON's data with everything else; otherwise the erasers re-apply it below.
                if ($siloErased && $tombstone->appliedAt === null) {
                    $this->hub->markApplied($tombstone->tombstoneId, $this->clock->now()->value);
                }
                $people = $people || !$siloErased;
                continue;
            }
            if ($tombstone->appliedAt !== null && !$force) {
                continue;
            }
            $this->storage->apply($tombstone, $placementRef);
            if ($tombstone->appliedAt === null) {
                $this->hub->markApplied($tombstone->tombstoneId, $this->clock->now()->value);
            }
            ++$applied;
        }
        if ($people && $force) {
            // Spec 9.3: a restored Silo must not bring back an erased PERSON's data. Fail closed without the erasers.
            $erasures = $this->erasures ?? throw new SiloKitException(ErrorCode::ErasureUnavailable,
                "{$siloId->value} has PERSON erasures to re-apply, but no erasers are wired.");
            $applied += $erasures->reapplySilo($operator, $siloId);
        }

        return $applied;
    }

    private function control(SiloContext $operator, SiloId $siloId, string $from, string $to, string $trigger, string $action, string $eventType, string $reason): Id
    {
        $this->authorize($operator, $action, $siloId);
        self::requireReason($reason);
        $controlEntry = Id::generate(IdType::ControlEntry);
        $this->transition($operator, $siloId, $from, $to, $trigger, $action, $reason, [],
            [$eventType, ['silo_id' => $siloId->value, 'control_entry_id' => $controlEntry->value]], $controlEntry);

        return $controlEntry;
    }

    /**
     * @param array<string, bool|callable(): bool> $guards
     * @param array{0: string, 1: array<string, mixed>}|null $event type and data; sequenced by registry version
     */
    private function transition(SiloContext $operator, SiloId $siloId, string $from, string $to, string $trigger, string $action, string $reason, array $guards, ?array $event, ?Id $controlEntry = null): void
    {
        $record = $this->record($siloId);
        if ($record->status !== $from) {
            throw new SiloKitException(ErrorCode::InvalidTransition, "Silo is {$record->status}, not {$from}.");
        }
        Guards::enforce($this->machine->require($from, $to, $trigger), $guards);
        $events = $event === null ? [] : [$this->event($operator, $siloId, $record->registryVersion + 1, $event[0], $event[1])];
        $this->apply(new SiloChange($siloId, $record->registryVersion, $from, $to, $controlEntry, $action, $reason, $operator->principal->id()->value, null, $events, $operator));
    }

    private function apply(SiloChange $change): void
    {
        try {
            $this->hub->apply($change);
        } catch (ConcurrentChange $e) {
            throw new SiloKitException(ErrorCode::ConcurrencyConflict, 'The Silo changed concurrently; retry.', $e);
        }
    }

    private function record(SiloId $siloId): \SiloKit\Core\Silo\SiloRecord
    {
        return $this->registry->find($siloId) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown Silo.');
    }

    private function authorize(SiloContext $operator, string $action, SiloId $target): void
    {
        $this->authorizer->authorize(new PolicyRequest($operator, $action, 'silo', $target->value, ['is_platform_silo' => true]), sensitive: true);
    }

    /** Without a financial module, deletion is allowed only if no money module could hold funds. */
    private function financial(SiloId $siloId, string $what): bool
    {
        if ($this->finances !== null) {
            return $what === 'funds' ? $this->finances->hasUnsettledFunds($siloId) : $this->finances->hasOpenDisputes($siloId);
        }
        foreach ($this->modules->installed() as $name) {
            if ($this->modules->manifest($name)->class === ModuleClass::MandatoryWhenMoneyEnabled) {
                throw new SiloKitException(ErrorCode::FinancialEnforcementUnavailable, 'Cannot verify funds or disputes: no financial position is available.');
            }
        }

        return false;
    }

    /** @param array<string, mixed> $data */
    private function event(SiloContext $operator, SiloId $siloId, int $sequence, string $type, array $data): EventEnvelope
    {
        return new EventEnvelope(Id::generate(IdType::Event), $type, 1, Scope::hub(), 'silo', $siloId->value, $sequence,
            $this->clock->now(), 'module-core', $operator->correlationId, null, $operator->requestId, $data);
    }

    private static function requireReason(string $reason): void
    {
        if (trim($reason) === '' || mb_strlen($reason) > 2000) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'A reason of 1–2000 characters is required.');
        }
    }
}
