<?php

declare(strict_types=1);

namespace SiloKit\Core\Policy;

use SiloKit\Contracts\Authentication\DelegationRules;
use SiloKit\Contracts\Context\InitiatedVia;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Policy\PolicyDecision;
use SiloKit\Contracts\Policy\PolicyDecisionPoint;
use SiloKit\Contracts\Policy\PolicyRequest;

/**
 * Deny-by-default evaluation of one Silo's policy (spec 2.5, contracts policy/document):
 * any matching DENY wins; otherwise a matching ALLOW is required; otherwise DENY.
 * A rule naming no roles or service principals matches nobody. All conditions must hold.
 * Role alone is never enough when a rule has conditions. `security.initiated_via` is taken from the request's
 * security context (D64); a caller's own `security.*` attributes are ignored.
 *
 * Rule policy.agent-client (D73): a request an agent makes for a person is checked before any rule, against the live
 * delegation its context carries: none, a blocked client, a never-delegable action, or one outside the scopes granted
 * is a DENY whatever the rules say. Then the rules apply as to the person, with `agent.client_status` set, so a rule
 * may ask for a verified agent. A caller's own `agent.*` attributes are ignored.
 *
 * Rule policy.field-disclosure (D71): a READ rule may list the fields it discloses (ALLOW) or withholds (DENY),
 * and the viewer relations it applies to. The decision gives the union of the matching ALLOW rules' fields (null
 * when one lists none) and the withheld fields; nothing left to disclose is a DENY.
 */
final class PolicyEngine implements PolicyDecisionPoint
{
    public function __construct(private readonly PolicyDocument $document)
    {
    }

    public function decide(PolicyRequest $request): PolicyDecision
    {
        $id = Id::generate(IdType::Decision);

        // A policy never applies across Silos.
        if (!$this->document->siloId->equals($request->context->siloId)) {
            return new PolicyDecision($id, Effect::Deny, [], 'policy_silo_mismatch', null);
        }

        if ($request->context->security->initiatedVia === InitiatedVia::Agent) {
            $d = $request->context->delegation;
            $refused = DelegationRules::precheck($d?->clientStatus, $d?->covers, $request->action, $request->resourceType);
            if ($refused !== null) {
                return new PolicyDecision($id, Effect::Deny, [], $refused, $this->document->version);
            }
        }

        $allow = [];
        $deny = [];
        $listed = [];
        $all = false;
        $allowed = false;
        $withheld = [];
        foreach ($this->document->rules as $rule) {
            if (!$this->matches($rule, $request)) {
                continue;
            }
            $fields = $rule['fields'] ?? null;
            if ($rule['effect'] === Effect::Deny->value) {
                if ($fields === null) {
                    $deny[] = $rule['rule_id'];
                } else { // rule policy.field-disclosure (D71): a DENY with fields withholds them only
                    $allow[] = $rule['rule_id'];
                    array_push($withheld, ...$fields);
                }
            } else {
                $allow[] = $rule['rule_id'];
                $fields === null ? $all = true : array_push($listed, ...$fields);
                $allowed = true;
            }
        }
        $version = $this->document->version;
        if ($deny !== []) {
            return new PolicyDecision($id, Effect::Deny, $deny, 'deny_rule_matched', $version);
        }
        if (!$allowed) {
            return new PolicyDecision($id, Effect::Deny, [], 'no_matching_allow', $version);
        }
        $withheld = array_values(array_unique($withheld));
        sort($withheld);
        if ($all) {
            return new PolicyDecision($id, Effect::Allow, $allow, 'allow_rule_matched', $version, null, $withheld);
        }
        $disclosed = array_values(array_diff(array_unique($listed), $withheld));
        sort($disclosed);

        return $disclosed === []
            ? new PolicyDecision($id, Effect::Deny, $allow, 'no_fields_disclosed', $version)
            : new PolicyDecision($id, Effect::Allow, $allow, 'allow_rule_matched', $version, $disclosed);
    }

    /** @param array<string, mixed> $rule */
    private function matches(array $rule, PolicyRequest $request): bool
    {
        $principal = $request->context->principal;
        $who = $principal->isService()
            ? \in_array($principal->servicePrincipalId->value, $rule['service_principal_ids'], true)
            : array_intersect($request->context->roles, $rule['roles']) !== [];

        if (!$who || !\in_array($request->action, $rule['actions'], true) || !\in_array($request->resourceType, $rule['resource_types'], true)) {
            return false;
        }
        // Rule policy.field-disclosure (D71): a rule with viewers matches only a request whose viewer is listed; one
        // without, only a request without a viewer.
        $viewer = $request->viewer;
        if (isset($rule['viewers']) ? $viewer === null || !\in_array($viewer->relation, $rule['viewers'], true) : $viewer !== null) {
            return false;
        }
        // Rules policy.initiated-via (D64) and policy.field-disclosure: `security.*` and `viewer.*` attributes come from
        // the request's security context and viewer, never the caller.
        $attributes = array_filter($request->attributes, static fn (string $k): bool => !str_starts_with($k, 'security.') && !str_starts_with($k, 'viewer.')
            && !str_starts_with($k, 'agent.'), ARRAY_FILTER_USE_KEY);
        $attributes['security.initiated_via'] = $request->context->security->initiatedVia->value;
        if ($request->context->delegation !== null) { // D73: past the precheck, so the delegation is there
            $attributes['agent.client_status'] = $request->context->delegation->clientStatus->value;
        }
        if ($viewer !== null) {
            $attributes['viewer.relation'] = $viewer->relation;
        }
        foreach ($rule['conditions'] as $condition) {
            if (!$this->holds($condition, $attributes)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $condition
     * @param array<string, scalar|null> $attributes
     */
    private function holds(array $condition, array $attributes): bool
    {
        $actual = $attributes[$condition['attribute']] ?? null;
        if ($actual === null) {
            return false; // a missing attribute never satisfies a condition
        }
        $value = $condition['value'] ?? null;
        $numeric = (\is_int($actual) || \is_float($actual)) && (\is_int($value) || \is_float($value));

        return match ($condition['operator']) {
            'eq' => $actual === $value,
            'neq' => $actual !== $value,
            'in' => \is_array($value) && \in_array($actual, $value, true),
            'lte' => $numeric && $actual <= $value,
            'gte' => $numeric && $actual >= $value,
            'is_true' => $actual === true,
            'is_false' => $actual === false,
            default => false,
        };
    }
}
