<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyEngine;
use SiloKit\Core\Tests\Contexts;

final class PolicyEngineTest extends TestCase
{
    /** @param list<array<string, mixed>> $rules */
    private static function engine(array $rules, string $silo = 'SILO-MY-FAKA-ZA'): PolicyEngine
    {
        return new PolicyEngine(PolicyDocument::fromContract([
            'policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => $silo, 'rules' => $rules,
        ]));
    }

    private const SELLER_SHIPS = ['rule_id' => 'ship', 'effect' => 'ALLOW', 'roles' => ['seller'], 'actions' => ['SHIP'], 'resource_types' => ['order'],
        'conditions' => [['attribute' => 'is_seller', 'operator' => 'is_true']]];

    public function testPolicyNeverAppliesToAnotherSilo(): void
    {
        $engine = self::engine([self::SELLER_SHIPS], 'SILO-OTHER-ZA');
        $decision = $engine->decide(new PolicyRequest(Contexts::persona(['seller']), 'SHIP', 'order', null, ['is_seller' => true]));
        self::assertFalse($decision->allowed());
        self::assertSame('policy_silo_mismatch', $decision->reason);
    }

    public function testMissingAttributeAndLooseTypesNeverSatisfyConditions(): void
    {
        $engine = self::engine([self::SELLER_SHIPS]);
        foreach ([[], ['is_seller' => 1], ['is_seller' => 'true'], ['is_seller' => null]] as $attributes) {
            self::assertFalse($engine->decide(new PolicyRequest(Contexts::persona(['seller']), 'SHIP', 'order', null, $attributes))->allowed());
        }
        self::assertTrue($engine->decide(new PolicyRequest(Contexts::persona(['seller']), 'SHIP', 'order', null, ['is_seller' => true]))->allowed());
    }

    public function testServicePrincipalsMatchOnlyByIdNeverByRole(): void
    {
        $worker = Id::generate(IdType::ServicePrincipal);
        $engine = self::engine([
            ['rule_id' => 'w', 'effect' => 'ALLOW', 'service_principal_ids' => [$worker->value], 'actions' => ['PUBLISH'], 'resource_types' => ['outbox']],
            ['rule_id' => 'r', 'effect' => 'ALLOW', 'roles' => ['admin'], 'actions' => ['PUBLISH'], 'resource_types' => ['outbox']],
        ]);
        self::assertTrue($engine->decide(new PolicyRequest(Contexts::service($worker), 'PUBLISH', 'outbox', null))->allowed());
        self::assertFalse($engine->decide(new PolicyRequest(Contexts::service(Id::generate(IdType::ServicePrincipal)), 'PUBLISH', 'outbox', null))->allowed());
    }

    public function testNumericAndSetOperators(): void
    {
        $engine = self::engine([['rule_id' => 'small', 'effect' => 'ALLOW', 'roles' => ['support'], 'actions' => ['REFUND'], 'resource_types' => ['escrow'],
            'conditions' => [['attribute' => 'amount', 'operator' => 'lte', 'value' => 100000], ['attribute' => 'currency', 'operator' => 'in', 'value' => ['ZAR']]]]]);
        $ask = fn (array $a): bool => $engine->decide(new PolicyRequest(Contexts::persona(['support']), 'REFUND', 'escrow', null, $a))->allowed();
        self::assertTrue($ask(['amount' => 100000, 'currency' => 'ZAR']));
        self::assertFalse($ask(['amount' => 100001, 'currency' => 'ZAR']));
        self::assertFalse($ask(['amount' => '1', 'currency' => 'ZAR']), 'numeric strings are not numbers');
        self::assertFalse($ask(['amount' => 1, 'currency' => 'USD']));
    }

    public function testMalformedDocumentsAreRejected(): void
    {
        foreach ([
            [['rule_id' => 'x', 'effect' => 'MAYBE', 'actions' => ['READ'], 'resource_types' => ['order']]],
            [['rule_id' => 'x', 'effect' => 'ALLOW', 'actions' => [], 'resource_types' => ['order']]],
            [['rule_id' => 'x', 'effect' => 'ALLOW', 'actions' => ['READ'], 'resource_types' => ['order'], 'conditions' => [['attribute' => 'a', 'operator' => 'regex']]]],
            [['rule_id' => 'x', 'effect' => 'ALLOW', 'actions' => ['READ'], 'resource_types' => ['order'], 'silo_id' => '*']],
        ] as $rules) {
            try {
                self::engine($rules);
                self::fail('Accepted a malformed policy.');
            } catch (ContractViolation) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testAuthorizerAuditsDenialsAndFailsClosedWithoutAudit(): void
    {
        $audit = new class implements AuditWriter {
            /** @var list<string> */
            public array $results = [];
            public bool $down = false;

            public function record(SiloContext $context, string $action, string $resourceType, ?string $resourceId, AuditResult $result,
                ?string $reason = null, ?array $before = null, ?array $after = null, ?Effect $decision = null, ?string $policyVersion = null): string
            {
                if ($this->down) {
                    throw new SiloKitException(ErrorCode::AuditUnavailable);
                }
                $this->results[] = "{$action}:{$result->value}:{$reason}:{$decision?->value}:{$policyVersion}";

                return (string) Id::generate(IdType::Audit);
            }
        };
        $authorizer = new Authorizer(self::engine([self::SELLER_SHIPS]), $audit);
        $ship = new PolicyRequest(Contexts::persona(['seller']), 'SHIP', 'order', null, ['is_seller' => true]);
        $refund = new PolicyRequest(Contexts::persona(['seller']), 'REFUND', 'escrow', null);

        $authorizer->authorize($ship, sensitive: true);
        try {
            $authorizer->authorize($refund);
            self::fail('Refund must be denied.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::PolicyDenied, $e->errorCode);
        }
        self::assertSame(['SHIP:success:allow_rule_matched:ALLOW:1.0.0', 'REFUND:denied:no_matching_allow:DENY:1.0.0'], $audit->results);

        $audit->down = true;
        try {
            $authorizer->authorize($ship, sensitive: true);
            self::fail('Sensitive action must fail closed without audit.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::AuditUnavailable, $e->errorCode);
        }
        try {
            $authorizer->authorize($refund);
            self::fail('An audit outage must never turn a denial into an allow.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::PolicyDenied, $e->errorCode);
        }
    }
}
