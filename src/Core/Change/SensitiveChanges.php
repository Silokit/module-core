<?php

declare(strict_types=1);

namespace SiloKit\Core\Change;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Change\ApprovedChanges;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Time\Clock;

/**
 * The sensitive-change approval workflow (v12.1.1 §11.3–11.4: DETECT, EXPLAIN, PROPOSE, AUTHORIZE,
 * EXECUTE, VERIFY, AUDIT; contracts deployment/change, sensitive-change machine, rule change.digest).
 *
 * A proposal's `proposed_after_state` is exactly the operation to perform; its digest (RFC 8785
 * SHA-256) is what an approval binds to, so an approval covers that operation and nothing else.
 * Validation must pass first, the approver is never the proposer, and every step is authorized
 * (resource `change`) and audited. Detection and explanation happen before Core sees the change (Live
 * Agent); a change enters here proposed.
 *
 * As ApprovedChanges it answers modules' `approved_change` guards: approved means authorized or
 * executing, in the context's Silo, of that type, for that digest. Database errors propagate, so the
 * guard fails closed.
 */
final class SensitiveChanges implements ApprovedChanges
{
    public const TYPES = ['production_deployment', 'dns', 'database_migration', 'payment_configuration', 'security_policy', 'configuration'];
    private const LIVE = ['authorized', 'executing'];

    public function __construct(
        private readonly \Closure $hub,
        private readonly Authorization $authorization,
        private readonly AuditWriter $audit,
        private readonly Clock $clock,
    ) {
    }

    /** The digest an approval for this proposal binds to. @param array<string, mixed> $proposedAfterState */
    public static function digest(array $proposedAfterState): string
    {
        return CanonicalJson::digest($proposedAfterState);
    }

    /**
     * @param array{type: string, proposed_after_state: array<string, mixed>, rollback_strategy: string} $request contracts deployment/propose-change-request
     * @param array<string, mixed> $beforeState
     * @return array<string, mixed> contracts deployment/change
     */
    public function propose(SiloContext $context, array $request, array $beforeState = []): array
    {
        $keys = array_keys($request);
        sort($keys);
        if ($keys !== ['proposed_after_state', 'rollback_strategy', 'type'] || !\in_array($request['type'], self::TYPES, true)
            || !\is_array($request['proposed_after_state']) || $request['proposed_after_state'] === [] || array_is_list($request['proposed_after_state'])
            || !\is_string($request['rollback_strategy']) || trim($request['rollback_strategy']) === '' || mb_strlen($request['rollback_strategy']) > 2000) {
            throw ContractViolation::validation('A proposal is {type, proposed_after_state (an object), rollback_strategy}.');
        }
        $this->authorization->authorize(new PolicyRequest($context, 'PROPOSE', 'change', null, ['type' => $request['type']]), sensitive: true);
        $id = Id::generate(IdType::Change)->value;
        $digest = self::digest($request['proposed_after_state']);
        ($this->hub)()->prepare("INSERT INTO silokit_changes (change_id, silo_id, type, stage, proposed_by, before_state, proposed_after_state, proposal_digest,
                rollback_strategy, audit_ids) VALUES (:id, :silo, :type, 'proposed', :by, :before::jsonb, :after::jsonb, :digest, :rollback, :audits::jsonb)")
            ->execute(['id' => $id, 'silo' => $context->siloId->value, 'type' => $request['type'], 'by' => $context->principal->id()->value,
                'before' => self::json($beforeState === [] ? new \stdClass() : $beforeState), 'after' => self::json($request['proposed_after_state']), 'digest' => $digest,
                'rollback' => $request['rollback_strategy'], 'audits' => '[]']);
        $this->attach($id, $this->audit->record($context, 'PROPOSE', 'change', $id, AuditResult::Success, null, null,
            ['type' => $request['type'], 'proposal_digest' => $digest]));

        return $this->change($context, Id::of(IdType::Change, $id));
    }

    /** Records validation (the change was checked against the live system, e.g. a dry run). Only while proposed. */
    public function validate(SiloContext $context, Id $changeId, bool $passed, string $reportRef): array
    {
        $c = $this->own($context, $changeId, true);
        $this->authorization->authorize(new PolicyRequest($context, 'VALIDATE', 'change', $c['change_id'], ['type' => $c['type']]));
        if ($c['stage'] !== 'proposed' || trim($reportRef) === '') {
            throw new SiloKitException(ErrorCode::InvalidTransition, 'Only a proposed change is validated, with a report reference.');
        }
        $this->update($c, ['validation' => self::json(['passed' => $passed, 'report_ref' => $reportRef])]);
        $this->attach($c['change_id'], $this->audit->record($context, 'VALIDATE', 'change', $c['change_id'], $passed ? AuditResult::Success : AuditResult::Failed, $reportRef));

        return $this->change($context, $changeId);
    }

    /**
     * AUTHORIZE: an approver who is not the proposer approves exactly the digest they were shown.
     *
     * @param array{proposal_digest: string} $request contracts deployment/approve-change-request
     */
    public function approve(SiloContext $approver, Id $changeId, array $request): array
    {
        if (array_keys($request) !== ['proposal_digest'] || !\is_string($request['proposal_digest'])) {
            throw ContractViolation::validation('An approval is {proposal_digest}.');
        }
        $c = $this->own($approver, $changeId, true);
        $decision = $this->authorization->authorize(new PolicyRequest($approver, 'APPROVE', 'change', $c['change_id'], ['type' => $c['type']]), sensitive: true);
        if ($c['stage'] !== 'proposed') {
            throw new SiloKitException(ErrorCode::InvalidTransition, "The change is {$c['stage']}.");
        }
        if ($approver->principal->id()->value === $c['proposed_by']) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Nobody approves their own change.');
        }
        if (!hash_equals($c['proposal_digest'], $request['proposal_digest'])) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'The approval is for a different proposal than this change.');
        }
        $validation = $c['validation'] === null ? null : json_decode((string) $c['validation'], true);
        if (($validation['passed'] ?? false) !== true) {
            throw new SiloKitException(ErrorCode::InvalidTransition, 'Validation has not passed.');
        }
        $this->update($c, ['stage' => 'authorized', 'approval' => self::json(['approver' => $approver->principal->id()->value,
            'policy_decision_id' => $decision->decisionId->value, 'approved_at' => $this->clock->now()->toString(), 'proposal_digest' => $c['proposal_digest']])]);
        $this->attach($c['change_id'], $this->audit->record($approver, 'APPROVE', 'change', $c['change_id'], AuditResult::Success, null, null,
            ['proposal_digest' => $c['proposal_digest']]));

        return $this->change($approver, $changeId);
    }

    public function reject(SiloContext $context, Id $changeId, string $reason): array
    {
        if (trim($reason) === '') {
            throw ContractViolation::validation('A rejection records a reason.');
        }
        $c = $this->own($context, $changeId, true);
        $this->authorization->authorize(new PolicyRequest($context, 'APPROVE', 'change', $c['change_id'], ['type' => $c['type']]), sensitive: true);
        if ($c['stage'] !== 'proposed') {
            throw new SiloKitException(ErrorCode::InvalidTransition, "The change is {$c['stage']}.");
        }
        $this->update($c, ['stage' => 'rejected']);
        $this->attach($c['change_id'], $this->audit->record($context, 'REJECT', 'change', $c['change_id'], AuditResult::Success, $reason));

        return $this->change($context, $changeId);
    }

    /**
     * EXECUTE, VERIFY, AUDIT, and failure: the executor (Deployment Controller, a module) reports
     * progress. Moving to executing re-checks the digest (guard digest_unchanged).
     *
     * @param string $to executing, verifying, audited, failed or rolled_back
     */
    public function advance(SiloContext $context, Id $changeId, string $to, ?string $digest = null, ?string $result = null): array
    {
        $c = $this->own($context, $changeId, true);
        $this->authorization->authorize(new PolicyRequest($context, 'EXECUTE', 'change', $c['change_id'], ['type' => $c['type'], 'stage' => $to]), sensitive: true);
        if ($to === 'executing' && ($digest === null || !hash_equals($c['proposal_digest'], $digest))) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'What is being executed is not what was approved.');
        }
        if (!\in_array($to, ['executing', 'verifying', 'audited', 'failed', 'rolled_back'], true)) {
            throw ContractViolation::validation('Unknown stage.');
        }
        try {
            $this->update($c, ['stage' => $to] + ($result === null ? [] : ['execution_result' => $result]));
        } catch (\PDOException $e) {
            throw $e->getCode() === '23514' ? new SiloKitException(ErrorCode::InvalidTransition, "A {$c['stage']} change does not move to {$to}.") : $e;
        }
        $this->attach($c['change_id'], $this->audit->record($context, strtoupper($to), 'change', $c['change_id'], $to === 'failed' ? AuditResult::Failed : AuditResult::Success, $result));

        return $this->change($context, $changeId);
    }

    public function approved(SiloContext $context, Id $changeId, string $type, string $proposalDigest): bool
    {
        if ($changeId->type !== IdType::Change) {
            return false;
        }
        $q = ($this->hub)()->prepare('SELECT silo_id, type, stage, approval ->> \'proposal_digest\' AS digest FROM silokit_changes WHERE change_id = :id');
        $q->execute(['id' => $changeId->value]);
        $c = $q->fetch(\PDO::FETCH_ASSOC);

        return $c !== false && $c['silo_id'] === $context->siloId->value && $c['type'] === $type && \in_array($c['stage'], self::LIVE, true)
            && \is_string($c['digest']) && hash_equals($c['digest'], $proposalDigest);
    }

    /** @return array<string, mixed> contracts deployment/change */
    public function change(SiloContext $context, Id $changeId): array
    {
        $c = $this->own($context, $changeId, false);
        $json = static fn (?string $v): mixed => $v === null ? null : json_decode($v, true, 64, JSON_THROW_ON_ERROR);

        return ['change_id' => $c['change_id'], 'silo_id' => $c['silo_id'], 'type' => $c['type'], 'stage' => $c['stage'], 'proposed_by' => $c['proposed_by'],
            'before_state' => (object) $json($c['before_state']), 'proposed_after_state' => (object) $json($c['proposed_after_state']),
            'validation' => $json($c['validation']), 'approval' => $json($c['approval']), 'proposal_digest' => $c['proposal_digest'],
            'execution_result' => $c['execution_result'], 'rollback_strategy' => $c['rollback_strategy'], 'audit_ids' => $json($c['audit_ids'])];
    }

    /** @return array<string, mixed> the row, only in the context's Silo */
    private function own(SiloContext $context, Id $changeId, bool $lock): array
    {
        if ($changeId->type !== IdType::Change) {
            throw ContractViolation::validation('A change id is required.');
        }
        $q = ($this->hub)()->prepare('SELECT * FROM silokit_changes WHERE change_id = :id' . ($lock ? ' FOR UPDATE' : ''));
        $q->execute(['id' => $changeId->value]);
        $c = $q->fetch(\PDO::FETCH_ASSOC);
        if ($c === false || $c['silo_id'] !== $context->siloId->value) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown change.');
        }

        return $c;
    }

    /** Applies a step only if the change is still where it was read (no lost updates). @param array<string, mixed> $row @param array<string, string> $set */
    private function update(array $row, array $set): void
    {
        $assign = implode(', ', array_map(static fn (string $k): string => \in_array($k, ['validation', 'approval', 'audit_ids'], true) ? "{$k} = :{$k}::jsonb" : "{$k} = :{$k}", array_keys($set)));
        $u = ($this->hub)()->prepare("UPDATE silokit_changes SET {$assign} WHERE change_id = :where_id AND stage = :where_stage");
        $u->execute($set + ['where_id' => $row['change_id'], 'where_stage' => $row['stage']]);
        if ($u->rowCount() !== 1) {
            throw new SiloKitException(ErrorCode::ConcurrencyConflict, 'The change moved concurrently; reload it.');
        }
    }

    /** Links an audit record to the change, after the step it records has been written. */
    private function attach(string $changeId, string $auditId): void
    {
        ($this->hub)()->prepare("UPDATE silokit_changes SET audit_ids = audit_ids || jsonb_build_array(:a::text) WHERE change_id = :id")->execute(['a' => $auditId, 'id' => $changeId]);
    }

    private static function json(mixed $value): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }
}
