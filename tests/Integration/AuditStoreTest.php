<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Audit\AuditSequenceConflict;
use SiloKit\Core\Postgres\PgAuditLog;
use SiloKit\Core\Postgres\PgHubAuditLog;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Spec 14.4: audit tampering is prevented or detected. */
final class AuditStoreTest extends PgTestCase
{
    public function testStoredChainVerifiesAndCannotBeEdited(): void
    {
        $context = self::context('SILO-AUD');
        $tx = self::tx();
        foreach (['CREATE', 'PAY', 'CONFIRM'] as $action) {
            $tx->run($context, fn (\PDO $p) => (new AuditRecorder(new PgAuditLog($p), new FixedClock()))
                ->record($context, $action, 'order', null, AuditResult::Success, after: []));
        }
        $records = $tx->run($context, fn (\PDO $p) => (new PgAuditLog($p))->read(Scope::silo(SiloId::of('SILO-AUD'))));
        self::assertCount(3, $records);
        self::assertTrue(AuditChain::verify($records, ['sequence' => '3', 'head_hash' => $records[2]['hash']]));

        foreach (["UPDATE silokit_audit_records SET record = record || '{\"result\":\"denied\"}'", 'DELETE FROM silokit_audit_records'] as $sql) {
            try {
                $tx->run($context, fn (\PDO $p) => $p->exec($sql));
                self::fail("Allowed: {$sql}");
            } catch (\PDOException) {
                $this->addToAssertionCount(1);
            }
        }
        // Even the owner is stopped by the trigger.
        $this->expectException(\PDOException::class);
        self::$admin->exec('DELETE FROM silokit_audit_records');
    }

    /** D64: an action the person confirmed from the assistant says so in the chain; a direct one is as before. */
    public function testAnAssistantProposedActionIsRecordedAsSuch(): void
    {
        $context = self::context('SILO-AUDAI');
        $tx = self::tx();
        foreach ([$context, $context->viaAssistant()] as $c) {
            $tx->run($c, fn (\PDO $p) => (new AuditRecorder(new PgAuditLog($p), new FixedClock()))
                ->record($c, 'UPDATE', 'payee_account', null, AuditResult::Success, after: []));
        }
        $records = $tx->run($context, fn (\PDO $p) => (new PgAuditLog($p))->read(Scope::silo(SiloId::of('SILO-AUDAI'))));
        self::assertArrayNotHasKey('initiated_via', (array) $records[0]['security_context'], 'direct is left out, as before D64');
        self::assertSame('assistant', ((array) $records[1]['security_context'])['initiated_via']);
        self::assertTrue(AuditChain::verify($records, ['sequence' => '2', 'head_hash' => $records[1]['hash']]));
    }

    /** Regression: head() sorted the sequence as text, so '9' came after '10' and every stream jammed at its tenth record. */
    public function testStreamsKeepGrowingPastTenRecordsInSiloAndHub(): void
    {
        $context = self::context('SILO-TEN');
        $tx = self::tx();
        for ($i = 0; $i < 12; ++$i) {
            $tx->run($context, fn (\PDO $p) => (new AuditRecorder(new PgAuditLog($p), new FixedClock()))
                ->record($context, 'CREATE', 'order', null, AuditResult::Success));
        }
        $records = $tx->run($context, fn (\PDO $p) => (new PgAuditLog($p))->read(Scope::silo(SiloId::of('SILO-TEN'))));
        self::assertSame(['12', $records[11]['hash']], [$records[11]['sequence'], $tx->run($context, fn (\PDO $p) => (new PgAuditLog($p))->head(Scope::silo(SiloId::of('SILO-TEN'))))['hash']]);
        self::assertTrue(AuditChain::verify($records, ['sequence' => '12', 'head_hash' => $records[11]['hash']]));

        $hub = self::appConnections()->get('hub');
        for ($i = 0; $i < 12; ++$i) {
            (new AuditRecorder(new PgHubAuditLog($hub), new FixedClock()))
                ->recordToStream(Scope::hub(), $context, SiloId::of('SILO-TEN'), 'SUSPEND', 'silo', 'SILO-TEN', AuditResult::Success);
        }
        self::assertSame('12', (new PgHubAuditLog($hub))->head(Scope::hub())['sequence']);
    }

    public function testConcurrentWritersCannotShareASequence(): void
    {
        $context = self::context('SILO-RACE');
        $a = self::appConnections()->get('silo_main');
        $b = self::appConnections()->get('silo_main');
        foreach ([$a, $b] as $pdo) {
            $pdo->beginTransaction();
            $pdo->prepare("SELECT set_config('silokit.silo_id', 'SILO-RACE', true)")->execute();
        }
        $record = ['sequence' => '1', 'audit_id' => 'aud_01J00000000000000000000RA1', 'hash' => 'sha256:' . str_repeat('1', 64), 'previous_hash' => null];
        (new PgAuditLog($a))->append(Scope::silo($context->siloId), $record);
        $a->commit();

        $this->expectException(AuditSequenceConflict::class);
        try {
            (new PgAuditLog($b))->append(Scope::silo($context->siloId), ['audit_id' => 'aud_01J00000000000000000000RB1'] + $record);
        } finally {
            $b->rollBack();
        }
    }
}
