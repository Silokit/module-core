<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Policy\Viewer;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\CoreDisclosure;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyEngine;
use SiloKit\Core\Tests\Contexts;

/** D71, rule policy.field-disclosure: reading through the decision, and what the audit keeps. */
final class CoreDisclosureTest extends TestCase
{
    private const RECORD = ['label' => 'Parcel, Medium', 'contents' => 'Two shirts', 'value' => 50000, 'receiver_name' => 'Rudo Moyo', 'code' => '4821'];

    /** @var list<array{result: AuditResult, reason: ?string, after: ?array<string, mixed>}> */
    private array $audited = [];
    private bool $auditDown = false;

    public function testARunnerGetsOnlyTheRunnersFields(): void
    {
        $runner = new Viewer('runner', Id::generate(IdType::Person));
        self::assertSame(['label' => 'Parcel, Medium', 'receiver_name' => 'Rudo Moyo'], $this->disclosure()->disclose($this->request($runner), self::RECORD));
        self::assertSame(AuditResult::Success, $this->audited[0]['result']);
        self::assertSame(['relation' => 'runner', 'viewer_person_id' => $runner->personId?->value, 'fields' => ['label', 'receiver_name'],
            'withheld' => ['contents', 'value', 'code']], $this->audited[0]['after']['disclosure'] ?? null, 'names, never values');
        self::assertStringNotContainsString('Two shirts', (string) json_encode($this->audited));
    }

    public function testARequiredWithheldFieldDisclosesNothing(): void
    {
        try {
            $this->disclosure()->require($this->request(new Viewer('runner')), self::RECORD, ['value']);
            self::fail('disclosed');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::FieldWithheld, $e->errorCode);
        }
        self::assertSame([AuditResult::Denied, 'field_withheld', ['value']], [$this->audited[0]['result'], $this->audited[0]['reason'],
            $this->audited[0]['after']['disclosure']['withheld'] ?? null]);
        self::assertSame(['label' => 'Parcel, Medium', 'receiver_name' => 'Rudo Moyo'],
            $this->disclosure()->require($this->request(new Viewer('runner')), self::RECORD, ['receiver_name']));
    }

    public function testEveryFieldButTheWithheldAndTheApplicationsOwnProcessing(): void
    {
        self::assertSame(array_diff_key(self::RECORD, ['code' => 0]), $this->disclosure()->disclose($this->request(new Viewer('marshal')), self::RECORD));
        $this->audited = [];
        self::assertSame(self::RECORD, $this->disclosure()->disclose($this->request(null), self::RECORD));
        self::assertSame([], $this->audited, 'no viewer: an ordinary read');
    }

    public function testNoAuditNoDisclosure(): void
    {
        $this->auditDown = true;
        try {
            $this->disclosure()->disclose($this->request(new Viewer('runner')), self::RECORD);
            self::fail('disclosed without an audit record');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::AuditUnavailable, $e->errorCode);
        }
    }

    public function testAViewerNoRuleNamesIsDenied(): void
    {
        $this->expectExceptionObject(new SiloKitException(ErrorCode::PolicyDenied, 'Denied by Policy.'));
        $this->disclosure()->disclose($this->request(new Viewer('stranger')), self::RECORD);
    }

    private function request(?Viewer $viewer): PolicyRequest
    {
        return new PolicyRequest(Contexts::persona(['app']), 'READ', 'parcel', 'ORD-1001', [], $viewer);
    }

    private function disclosure(): CoreDisclosure
    {
        $rules = [
            ['rule_id' => 'all', 'effect' => 'ALLOW', 'roles' => ['app'], 'actions' => ['READ'], 'resource_types' => ['parcel']],
            ['rule_id' => 'runner', 'effect' => 'ALLOW', 'roles' => ['app'], 'actions' => ['READ'], 'resource_types' => ['parcel'],
                'viewers' => ['runner'], 'fields' => ['label', 'receiver_name']],
            ['rule_id' => 'marshal', 'effect' => 'ALLOW', 'roles' => ['app'], 'actions' => ['READ'], 'resource_types' => ['parcel'], 'viewers' => ['marshal']],
            ['rule_id' => 'marshal-code', 'effect' => 'DENY', 'roles' => ['app'], 'actions' => ['READ'], 'resource_types' => ['parcel'],
                'viewers' => ['marshal'], 'fields' => ['code']],
        ];
        $engine = new PolicyEngine(PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0',
            'silo_id' => 'SILO-MY-FAKA-ZA', 'rules' => $rules]));
        $test = $this;
        $audit = new class($test) implements AuditWriter {
            public function __construct(private readonly CoreDisclosureTest $test)
            {
            }

            public function record(SiloContext $context, string $action, string $resourceType, ?string $resourceId, AuditResult $result, ?string $reason = null,
                ?array $before = null, ?array $after = null, ?Effect $decision = null, ?string $policyVersion = null): string
            {
                return $this->test->audit($result, $reason, $after);
            }
        };

        return new CoreDisclosure(new Authorizer($engine, $audit), $audit);
    }

    /** @param array<string, mixed>|null $after */
    public function audit(AuditResult $result, ?string $reason, ?array $after): string
    {
        if ($this->auditDown && $after !== null) {
            throw new \RuntimeException('audit down');
        }
        $this->audited[] = ['result' => $result, 'reason' => $reason, 'after' => $after];

        return 'aud_x';
    }
}
