<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Conformance;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Policy\Viewer;
use SiloKit\Core\Module\ModuleManifest;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyEngine;
use SiloKit\Core\Tests\Contexts;

final class PolicyConformanceTest extends ContractsTestCase
{
    public function testPolicyEvaluationVectors(): void
    {
        $vectors = self::json('conformance/vectors/policy-evaluation.json');
        $engine = new PolicyEngine(PolicyDocument::fromContract([
            'policy_id' => (string) Id::generate(IdType::Policy),
            'version' => '1.0.0',
            'silo_id' => 'SILO-MY-FAKA-ZA',
            'rules' => $vectors['rules'],
        ]));

        foreach ($vectors['cases'] as $case) {
            $r = $case['request'];
            $context = isset($r['service_principal_id'])
                ? Contexts::service(Id::of(IdType::ServicePrincipal, $r['service_principal_id']))
                : Contexts::persona([$r['role']]);
            if (($r['security']['initiated_via'] ?? 'direct') === 'assistant') {
                $context = $context->viaAssistant();
            }
            $viewer = isset($r['viewer']) ? new Viewer($r['viewer']['relation']) : null;
            $decision = $engine->decide(new PolicyRequest($context, $r['action'], $r['resource_type'], null, $r['attributes'] ?? [], $viewer));
            self::assertSame($case['effect'], $decision->effect->value, $case['name']);
            if (\array_key_exists('fields', $case)) { // rule policy.field-disclosure (D71)
                self::assertSame([$case['fields'], $case['withheld']], [$decision->fields, $decision->withheld], $case['name']);
            }
            if (isset($case['reason'])) {
                self::assertSame($case['reason'], $decision->reason, $case['name']);
            }
        }
    }

    public function testFieldRulesAreReadOnly(): void
    {
        foreach (self::json('conformance/vectors/policy-evaluation.json')['rule_validity'] as $case) {
            $load = static fn () => PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0',
                'silo_id' => 'SILO-MY-FAKA-ZA', 'rules' => [$case['rule']]]);
            if ($case['valid']) {
                self::assertCount(1, $load()->rules, $case['name']);
            } else {
                try {
                    $load();
                    self::fail("{$case['name']}: loaded");
                } catch (ContractViolation) {
                    self::addToAssertionCount(1);
                }
            }
        }
    }

    public function testValidPolicyAndManifestFixturesLoad(): void
    {
        $manifest = ModuleManifest::fromContract(self::json('fixtures/valid/module__manifest__stokvel.json'));
        self::assertSame('stokvel', $manifest->name);
    }
}
