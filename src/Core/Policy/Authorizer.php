<?php

declare(strict_types=1);

namespace SiloKit\Core\Policy;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Authentication\DelegationRules;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Security\SecurityEvent;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyDecision;
use SiloKit\Contracts\Policy\PolicyDecisionPoint;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\SecuritySignals;

/**
 * The one entry point business code uses to authorize (spec 2.5, 8). Every denial is audited, and
 * so is every allowed sensitive action. If the audit record can't be written, a sensitive action
 * is refused (AUDIT_UNAVAILABLE): no unaudited money, Policy, secret or deploy change.
 */
final class Authorizer implements Authorization
{
    public function __construct(
        private readonly PolicyDecisionPoint $policy,
        private readonly AuditWriter $audit,
        /** Optional: Sniffer Dog is told about denials (repeated denials are smell 6). */
        private readonly ?SecuritySignals $signals = null,
    ) {
    }

    /** @throws SiloKitException POLICY_DENIED, SCOPE_NOT_GRANTED (an agent outside its delegation, D73 AG4) or AUDIT_UNAVAILABLE */
    public function authorize(PolicyRequest $request, bool $sensitive = false): PolicyDecision
    {
        $decision = $this->policy->decide($request);

        if (!$decision->allowed()) {
            $this->tryRecord($request, $decision, AuditResult::Denied);
            try {
                if ($this->signals !== null) {
                    SecurityEvent::policyDenied($request->context->principal->id()->value)->reportTo($this->signals, $request->context->siloId);
                }
            } catch (\Throwable) {
                // Reporting never turns a denial into anything else.
            }

            $code = DelegationRules::refusalCode($decision->reason);
            throw new SiloKitException($code, $code === ErrorCode::ScopeNotGranted
                ? 'The person has not allowed this agent to do that.' : 'Denied by Policy.');
        }

        if ($sensitive) {
            try {
                $this->record($request, $decision, AuditResult::Success);
            } catch (\Throwable $e) {
                throw new SiloKitException(ErrorCode::AuditUnavailable, 'Sensitive action refused: audit unavailable.', $e);
            }
        }

        return $decision;
    }

    /** A denial stands even if its audit record fails; the failure must not turn into an allow. */
    private function tryRecord(PolicyRequest $request, PolicyDecision $decision, AuditResult $result): void
    {
        try {
            $this->record($request, $decision, $result);
        } catch (\Throwable) {
            // Denied either way. Operators see the audit outage through AuditWriter's own alerting.
        }
    }

    private function record(PolicyRequest $request, PolicyDecision $decision, AuditResult $result): void
    {
        $this->audit->record(
            $request->context,
            $request->action,
            $request->resourceType,
            $request->resourceId,
            $result,
            $decision->reason,
            decision: $decision->effect,
            policyVersion: $decision->policyVersion,
        );
    }
}
