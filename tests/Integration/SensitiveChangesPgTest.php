<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Change\SensitiveChanges;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryPolicyStore;

/** v12.1.1 §11.3–11.4 and rule change.digest in the Hub database, as the application role. */
final class SensitiveChangesPgTest extends PgTestCase
{
    private const SHOP = 'SILO-CHG-SHOP';
    private const OTHER = 'SILO-CHG-OTHER';

    private SensitiveChanges $changes;
    private InMemoryAuditLog $audit;
    private SiloContext $agent;
    private SiloContext $approver;
    private SiloContext $deployer;

    protected function setUp(): void
    {
        $policies = new InMemoryPolicyStore();
        foreach ([self::SHOP, self::OTHER] as $silo) {
            $policies->active[$silo] = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => $silo, 'rules' => [
                ['rule_id' => 'agent', 'effect' => 'ALLOW', 'roles' => ['agent'], 'actions' => ['PROPOSE', 'VALIDATE'], 'resource_types' => ['change']],
                ['rule_id' => 'approver', 'effect' => 'ALLOW', 'roles' => ['approver'], 'actions' => ['APPROVE', 'PROPOSE', 'VALIDATE'], 'resource_types' => ['change']],
                ['rule_id' => 'deployer', 'effect' => 'ALLOW', 'roles' => ['deployer'], 'actions' => ['EXECUTE'], 'resource_types' => ['change']],
            ]]);
        }
        $clock = new FixedClock();
        $this->audit = new InMemoryAuditLog();
        $recorder = new AuditRecorder($this->audit, $clock);
        $hub = self::appConnections();
        $this->changes = new SensitiveChanges(static fn (): \PDO => $hub->get('hub'), new Authorizer(new StoredPolicy($policies), $recorder), $recorder, $clock);
        $this->agent = self::context(self::SHOP, ['agent']);
        $this->approver = self::context(self::SHOP, ['approver']);
        $this->deployer = self::context(self::SHOP, ['deployer']);
    }

    private static function valid(array $doc): void
    {
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', rtrim(getenv('SILOKIT_CONTRACTS_DIR') ?: \dirname(__DIR__, 2) . '/.contracts', '/') . '/');
        $result = $v->validate(json_decode((string) json_encode($doc)), 'https://silokit.local/contracts/schemas/deployment/change.schema.json');
        self::assertTrue($result->isValid(), json_encode($doc));
    }

    private static function code(callable $fn): ?string
    {
        try {
            $fn();
        } catch (SiloKitException $e) {
            return $e->errorCode->value;
        }

        return null;
    }

    private function proposed(array $after = ['operation' => 'activate', 'domain_id' => 'dom_01J00000000000000000000001', 'records' => []]): array
    {
        return $this->changes->propose($this->agent, ['type' => 'dns', 'proposed_after_state' => $after, 'rollback_strategy' => 'Remove the records.'], ['records' => []]);
    }

    public function testAProposalIsApprovedForExactlyItselfBySomeoneElseAfterValidation(): void
    {
        $after = ['operation' => 'activate', 'domain_id' => 'dom_01J00000000000000000000001', 'records' => [['type' => 'MX', 'name' => 'shop.example.com', 'value' => 'mx.example.net', 'ttl' => 3600]]];
        $change = $this->proposed($after);
        self::valid($change);
        $id = Id::of(IdType::Change, $change['change_id']);
        $digest = SensitiveChanges::digest($after);
        self::assertSame(['proposed', $digest], [$change['stage'], $change['proposal_digest']]);
        self::assertFalse($this->changes->approved($this->agent, $id, 'dns', $digest), 'proposed is not approved');

        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->changes->approve($this->approver, $id, ['proposal_digest' => $digest])), 'validation first');
        $this->changes->validate($this->agent, $id, false, 'dry-run://1');
        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->changes->approve($this->approver, $id, ['proposal_digest' => $digest])), 'validation failed');
        $this->changes->validate($this->agent, $id, true, 'dry-run://2');
        $selfApprover = $this->changes->propose($this->approver, ['type' => 'dns', 'proposed_after_state' => ['operation' => 'x'], 'rollback_strategy' => 'none needed']);
        $this->changes->validate($this->approver, Id::of(IdType::Change, $selfApprover['change_id']), true, 'dry-run://3');
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->changes->approve($this->approver, Id::of(IdType::Change, $selfApprover['change_id']),
            ['proposal_digest' => $selfApprover['proposal_digest']])), 'nobody approves their own change');
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->changes->approve($this->agent, $id, ['proposal_digest' => $digest])), 'only who Policy lets approve');
        self::assertSame('VALIDATION_FAILED', self::code(fn () => $this->changes->approve($this->approver, $id, ['proposal_digest' => SensitiveChanges::digest(['operation' => 'other'])])),
            'the approver approves what they were shown, and it must be this proposal');

        $approved = $this->changes->approve($this->approver, $id, ['proposal_digest' => $digest]);
        self::valid($approved);
        self::assertSame(['authorized', $this->approver->principal->id()->value], [$approved['stage'], $approved['approval']['approver']]);
        self::assertTrue($this->changes->approved($this->agent, $id, 'dns', $digest));
        self::assertFalse($this->changes->approved($this->agent, $id, 'dns', SensitiveChanges::digest($after + ['extra' => 1])), 'another proposal');
        self::assertFalse($this->changes->approved($this->agent, $id, 'production_deployment', $digest), 'another type');
        self::assertFalse($this->changes->approved(self::context(self::OTHER, ['agent']), $id, 'dns', $digest), 'another Silo');
        self::assertSame('RESOURCE_NOT_FOUND', self::code(fn () => $this->changes->change(self::context(self::OTHER, ['agent']), $id)));

        self::assertSame('VALIDATION_FAILED', self::code(fn () => $this->changes->advance($this->deployer, $id, 'executing', SensitiveChanges::digest(['operation' => 'swap']))),
            'what is executed is what was approved');
        $this->changes->advance($this->deployer, $id, 'executing', $digest);
        self::assertTrue($this->changes->approved($this->agent, $id, 'dns', $digest), 'still approved while executing');
        $this->changes->advance($this->deployer, $id, 'verifying', null, 'records applied');
        $done = $this->changes->advance($this->deployer, $id, 'audited');
        self::valid($done);
        self::assertFalse($this->changes->approved($this->agent, $id, 'dns', $digest), 'a finished change approves nothing more');
        self::assertCount(7, $done['audit_ids'], 'every step audited: propose, validate twice, approve, executing, verifying, audited');
    }

    public function testRejectedChangesAndSkippedStagesApproveNothing(): void
    {
        $change = $this->proposed();
        $id = Id::of(IdType::Change, $change['change_id']);
        $this->changes->validate($this->agent, $id, true, 'dry-run://1');
        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->changes->advance($this->deployer, $id, 'executing', $change['proposal_digest'])), 'not before approval');
        self::assertSame('rejected', $this->changes->reject($this->approver, $id, 'wrong records')['stage']);
        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->changes->approve($this->approver, $id, ['proposal_digest' => $change['proposal_digest']])));
        self::assertFalse($this->changes->approved($this->agent, $id, 'dns', $change['proposal_digest']));
    }

    public function testTheDatabaseRefusesEditedProposalsAndForgedApprovals(): void
    {
        $change = $this->proposed();
        $id = $change['change_id'];
        $hub = self::appConnections()->get('hub');
        $refused = static function (string $sql) use ($hub): string {
            try {
                $hub->exec($sql);
            } catch (\PDOException $e) {
                return $e->getMessage();
            }
            self::fail("the database accepted: {$sql}");
        };
        self::assertStringContainsString('keeps its proposal', $refused("UPDATE silokit_changes SET proposed_after_state = '{\"operation\": \"evil\"}' WHERE change_id = '{$id}'"));
        self::assertStringContainsString('approved_means_validated', $refused("UPDATE silokit_changes SET stage = 'authorized', approval = jsonb_build_object('approver', 'x',
            'proposal_digest', proposal_digest) WHERE change_id = '{$id}'"));
        self::assertStringContainsString('approval_bound', $refused("UPDATE silokit_changes SET stage = 'authorized', validation = '{\"passed\": true, \"report_ref\": \"r\"}',
            approval = jsonb_build_object('approver', proposed_by, 'proposal_digest', proposal_digest) WHERE change_id = '{$id}'"), 'self-approval, even written directly');
        self::assertStringContainsString('not a contract transition', $refused("UPDATE silokit_changes SET stage = 'executing' WHERE change_id = '{$id}'"));
        self::assertStringContainsString('permission denied', $refused("DELETE FROM silokit_changes WHERE change_id = '{$id}'"));
    }

    public function testChangeTypesAreALookupTableOnlyMigrationsGrow(): void
    {
        $change = $this->changes->propose($this->agent, ['type' => 'configuration', 'proposed_after_state' => ['key' => 'shop.codes.daily_cap', 'silo_id' => self::SHOP, 'value' => 50],
            'rollback_strategy' => 'Roll the setting back.'], ['value' => 10]);
        self::assertSame('configuration', $change['type'], 'added by migration 0009');
        self::valid($change);

        $hub = self::appConnections()->get('hub');
        $refused = static function (string $sql) use ($hub): string {
            try {
                $hub->exec($sql);
            } catch (\PDOException $e) {
                return $e->getMessage();
            }
            self::fail("the database accepted: {$sql}");
        };
        self::assertStringContainsString('only a migration adds a change type', $refused("INSERT INTO silokit_change_types (type) VALUES ('anything_goes')"));
        self::assertStringContainsString('never changed or removed', $refused("UPDATE silokit_change_types SET type = 'dns2' WHERE type = 'dns'"));
        self::assertStringContainsString('permission denied', $refused("DELETE FROM silokit_change_types WHERE type = 'dns'"));
        self::assertStringContainsString('silokit_changes_type_fkey', $refused("INSERT INTO silokit_changes (change_id, silo_id, type, stage, proposed_by, before_state,
            proposed_after_state, proposal_digest, rollback_strategy) VALUES ('chg_01JFVR8Z000000000000000001', '" . self::SHOP . "', 'anything_goes', 'proposed', 'x', '{}', '{\"a\": 1}',
            'sha256:" . str_repeat('0', 64) . "', 'r')"));
        $types = $hub->query('SELECT type FROM silokit_change_types ORDER BY type')->fetchAll(\PDO::FETCH_COLUMN);
        $expected = SensitiveChanges::TYPES;
        sort($expected);
        self::assertSame($expected, $types);
    }
}
