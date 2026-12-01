<?php

declare(strict_types=1);

namespace SiloKit\Core\Policy;

use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Policy\Effect;

/** A Silo's policy (contracts `schemas/policy/document`). Rules are validated on load. */
final class PolicyDocument
{
    private const OPERATORS = ['eq', 'neq', 'in', 'lte', 'gte', 'is_true', 'is_false'];
    private const RULE_KEYS = ['rule_id', 'effect', 'actions', 'resource_types', 'roles', 'service_principal_ids', 'conditions'];

    /** @param list<array<string, mixed>> $rules normalized rules */
    private function __construct(
        public readonly Id $policyId,
        public readonly string $version,
        public readonly SiloId $siloId,
        public readonly array $rules,
    ) {
    }

    /** @param array<string, mixed> $doc */
    public static function fromContract(array $doc): self
    {
        if (array_diff(array_keys($doc), ['policy_id', 'version', 'silo_id', 'rules']) !== [] || !\is_array($doc['rules'] ?? null)) {
            throw ContractViolation::validation('Policy document has unexpected or missing fields.');
        }
        if (!\is_string($doc['version'] ?? null) || preg_match('/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/D', $doc['version']) !== 1) {
            throw ContractViolation::validation('Policy version must be semver.');
        }

        return new self(
            Id::of(IdType::Policy, (string) ($doc['policy_id'] ?? '')),
            $doc['version'],
            SiloId::of((string) ($doc['silo_id'] ?? '')),
            array_map(self::rule(...), array_values($doc['rules'])),
        );
    }

    /**
     * @param array<string, mixed> $rule
     * @return array<string, mixed>
     */
    private static function rule(mixed $rule): array
    {
        if (!\is_array($rule) || array_diff(array_keys($rule), self::RULE_KEYS) !== []) {
            throw ContractViolation::validation('Policy rule has unexpected fields.');
        }
        foreach (['actions', 'resource_types'] as $key) {
            if (!\is_array($rule[$key] ?? null) || $rule[$key] === []) {
                throw ContractViolation::validation("Policy rule needs at least one entry in {$key}.");
            }
        }
        if (!\is_string($rule['rule_id'] ?? null) || Effect::tryFrom((string) ($rule['effect'] ?? '')) === null) {
            throw ContractViolation::validation('Policy rule needs a rule_id and an ALLOW or DENY effect.');
        }
        foreach ($rule['service_principal_ids'] ?? [] as $id) {
            Id::of(IdType::ServicePrincipal, (string) $id);
        }
        foreach ($rule['conditions'] ?? [] as $condition) {
            if (!\is_array($condition) || !\is_string($condition['attribute'] ?? null)
                || !\in_array($condition['operator'] ?? null, self::OPERATORS, true)
                || array_diff(array_keys($condition), ['attribute', 'operator', 'value']) !== []) {
                throw ContractViolation::validation('Policy condition is malformed.');
            }
        }

        return $rule + ['roles' => [], 'service_principal_ids' => [], 'conditions' => []];
    }
}
