<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Recovery\FinancialRecovery;
use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Audit\CheckpointStore;
use SiloKit\Core\Audit\CheckpointVerifier;
use SiloKit\Core\Lifecycle\SiloAdministration;
use SiloKit\Core\Lifecycle\SiloLifecycle;
use SiloKit\Core\Silo\SiloRegistry;

/**
 * Silo-specific restore (spec 12.2, 12.2.1, 12.2.2, 9.3). The Silo is closed for the whole procedure
 * and reopens only when the access checks pass and one writable primary is confirmed; money
 * operations open only when every check, financial ones included, has passed. A Silo restore never
 * restores Hub state: the Hub's registry and control journal stay authoritative.
 */
final class SiloRestore
{
    public function __construct(
        private readonly SiloLifecycle $lifecycle,
        private readonly SiloRegistry $registry,
        private readonly SiloAdministration $hub,
        private readonly Restorer $restorer,
        private readonly RecoveryStorage $storage,
        private readonly CheckpointStore $checkpoints,
        private readonly CheckpointVerifier $verifier,
        private readonly RecoveryReports $reports,
        private readonly Clock $clock,
        private readonly bool $liveMoney = false,
        private readonly ?FinancialRecovery $finances = null,
    ) {
    }

    public function run(SiloContext $operator, SiloId $siloId, Timestamp $incidentAt, Timestamp $pointInTime, string $reason): RecoveryReport
    {
        $record = $this->registry->find($siloId) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown Silo.');
        if (!\in_array($record->status, ['active', 'suspended'], true)) {
            throw new SiloKitException(ErrorCode::InvalidTransition, "A {$record->status} Silo can't be restored into service.");
        }
        $operation = Id::generate(IdType::Operation);
        $steps = array_map(static fn (string $n, string $t): array => ['name' => $n, 'target' => $t, 'status' => 'pending'],
            ['close', 'restore_data', 'reapply_deletions', 'reconcile', 'verify_audit', 'reopen'], ['hub', 'silo', 'silo', 'silo', 'silo', 'hub']);
        $workflow = function (string $status) use ($operation, $siloId, &$steps, $operator): void {
            $this->hub->recordWorkflow($operation, 'restore', $siloId, $status, $steps, $operator->correlationId);
        };
        $step = function (int $i, string $status) use (&$steps): void {
            $steps[$i]['status'] = $status;
        };

        $workflow('running');
        $cutover = $this->lifecycle->beginRestore($operator, $siloId, $reason);
        $step(0, 'done');

        try {
            $result = $this->restorer->restore($siloId, $record->placementRef, $pointInTime);
        } catch (\Throwable $e) {
            $step(1, 'failed');
            $workflow('needs_attention');

            throw new SiloKitException(ErrorCode::RecoveryMode, 'Restore failed; the Silo stays closed.', $e);
        }
        $step(1, 'done');
        $report = RecoveryReport::start(Scope::silo($siloId), $incidentAt, $result->recoveredTo, $this->liveMoney);

        // The Hub isn't restored by a Silo restore, so its control journal remains in force as-is.
        $report->pass('control_journal_replayed');

        $this->attempt($report, 'deletions_reapplied', fn () => $this->lifecycle->reapplyAfterRestore($operator, $siloId) >= 0);
        $step(2, $report->check('deletions_reapplied') === 'passed' ? 'done' : 'failed');

        $this->attempt($report, 'idempotency_verified', fn () => $this->storage->reconcileIdempotency($siloId, $record->placementRef) >= 0);
        $this->attempt($report, 'outbox_reconciled', fn () => $this->storage->reconcileOutbox($siloId, $record->placementRef) >= 0);
        if ($this->finances !== null) {
            try {
                foreach ($this->finances->reconcile($siloId) as $check => $passed) {
                    $passed === true ? $report->pass($check) : $report->fail($check);
                }
            } catch (\Throwable) {
                $report->fail('financial_integrity');
            }
        }
        $step(3, 'done');

        $this->attempt($report, 'hub_silo_consistency', fn (): bool => $this->auditConsistent($siloId, $record->placementRef));
        $step(4, $report->check('hub_silo_consistency') === 'passed' ? 'done' : 'failed');

        $now = $this->clock->now();
        if ($cutover && $report->canEnable('access') && $result->singleWritablePrimary) {
            $this->lifecycle->finishRestore($operator, $siloId, true, true);
            $report->enable('access', $now);
            foreach (RecoveryReport::OPERATIONS as $op) {
                if ($op !== 'access' && $report->canEnable($op)) {
                    $report->enable($op, $now);
                }
            }
            $step(5, 'done');
        }

        $this->reports->save($report->toContract());
        // Completed only if the access checks passed and, where the Silo was taken out of service, it reopened.
        $workflow($report->canEnable('access') && (!$cutover || $report->isEnabled('access')) ? 'completed' : 'needs_attention');

        return $report;
    }

    /**
     * After a restore whose financial checks didn't all pass (an unknown provider outcome, a discrepancy
     * that has since been fixed): re-runs them and enables the money operations they now allow, in a new
     * report that continues the latest one. Only someone with restore authority may do it; without a
     * financial module the checks stay pending and money stays off.
     */
    public function resumeMoney(SiloContext $operator, SiloId $siloId): RecoveryReport
    {
        $this->lifecycle->authorizeRecovery($operator, $siloId);
        $previous = $this->reports->latest($siloId) ?? throw new SiloKitException(ErrorCode::InvalidTransition, 'This Silo has no recovery to resume.');
        $report = RecoveryReport::continueFrom($previous);
        if (!$report->isEnabled('access')) {
            throw new SiloKitException(ErrorCode::RecoveryMode, 'The Silo has not reopened after its restore.');
        }
        if ($this->finances !== null) {
            try {
                foreach ($this->finances->reconcile($siloId) as $check => $passed) {
                    $passed === true ? $report->pass($check) : $report->fail($check);
                }
            } catch (\Throwable) {
                $report->fail('financial_integrity');
            }
        }
        $now = $this->clock->now();
        foreach (RecoveryReport::OPERATIONS as $op) {
            if ($op !== 'access' && $report->canEnable($op)) {
                $report->enable($op, $now);
            }
        }
        $this->reports->save($report->toContract());

        return $report;
    }

    /** The restored audit stream is intact and reaches the latest signed checkpoint (no lost tail). */
    private function auditConsistent(SiloId $siloId, string $placementRef): bool
    {
        $records = $this->storage->auditStream($siloId, $placementRef);
        $checkpoint = $this->checkpoints->latest(Scope::silo($siloId)->toContract());

        return $checkpoint === null ? AuditChain::verify($records) : $this->verifier->verify($records, $checkpoint) === [];
    }

    private function attempt(RecoveryReport $report, string $check, callable $work): void
    {
        try {
            $work() === true ? $report->pass($check) : $report->fail($check);
        } catch (\Throwable) {
            $report->fail($check);
        }
    }
}
