<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Event\Consumer;
use SiloKit\Contracts\Event\EventTransaction;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Database\MaintenanceTransaction;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Event\Dispatcher;
use SiloKit\Core\Event\OutboxRelay;
use SiloKit\Core\Postgres\PgAuditLog;
use SiloKit\Core\Postgres\PgEventTransaction;
use SiloKit\Core\Postgres\PgOutboxStore;
use SiloKit\Core\Postgres\PgRecoveryReports;
use SiloKit\Core\Postgres\PgRecoveryStorage;
use SiloKit\Core\Recovery\RecoveryReport;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** The remaining PostgreSQL adapters: post-restore reconciliation, recovery reports, Hub events. */
final class RecoveryAndHubEventsPgTest extends PgTestCase
{
    private static function maintenance(): MaintenanceTransaction
    {
        return new MaintenanceTransaction(new PgConnections(['maint' => ['dsn' => self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$siloDb),
            'username' => self::$maintRole, 'password' => self::$appPassword]]), ['pl-main' => 'maint']);
    }

    public function testPostRestoreReconciliationAndAuditStream(): void
    {
        $context = self::context('SILO-RCV');
        self::tx()->run($context, function (\PDO $p) use ($context): void {
            $recorder = new AuditRecorder(new PgAuditLog($p), new FixedClock());
            $recorder->record($context, 'CREATE', 'order', null, AuditResult::Success, after: []);
            $recorder->record($context, 'PAY', 'order', null, AuditResult::Success);
            $p->exec("INSERT INTO silokit_idempotency_records (silo_id, scope_key, principal_id, operation, key_hash, request_hash, status)
                VALUES ('SILO-RCV', 'silo:SILO-RCV', 'psn_x', 'pay', 'sha256:" . str_repeat('3', 64) . "', 'sha256:" . str_repeat('4', 64) . "', 'in_progress')");
            $p->exec("INSERT INTO silokit_outbox_messages (silo_id, event_id, event, status, lease_until, lease_token)
                VALUES ('SILO-RCV', 'evt_01J00000000000000000000RC1', '{}'::jsonb, 'publishing', now() + interval '1 hour', 'old-worker')");
        });
        $storage = new PgRecoveryStorage(self::maintenance());
        $silo = SiloId::of('SILO-RCV');

        self::assertSame(1, $storage->reconcileIdempotency($silo, 'pl-main'));
        self::assertSame(1, $storage->reconcileOutbox($silo, 'pl-main'));
        self::assertSame(0, $storage->reconcileIdempotency($silo, 'pl-main'), 'idempotent');
        $row = self::$admin->query("SELECT (SELECT status FROM silokit_idempotency_records WHERE silo_id = 'SILO-RCV') AS idem,
            (SELECT status || '/' || coalesce(lease_token, '-') FROM silokit_outbox_messages WHERE silo_id = 'SILO-RCV') AS outbox")->fetch();
        self::assertSame(['needs_reconciliation', 'pending/-'], [$row['idem'], $row['outbox']]);

        $stream = $storage->auditStream($silo, 'pl-main');
        self::assertCount(2, $stream);
        self::assertTrue(AuditChain::verify($stream), 'read back as objects, so {} still hashes as {}');
        self::assertSame([], $storage->auditStream(SiloId::of('SILO-OTHER-RCV'), 'pl-main'), 'scoped to the Silo');
    }

    public function testRecoveryReportsUpsert(): void
    {
        $hub = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        $reports = new PgRecoveryReports($hub);
        $report = RecoveryReport::start(Scope::silo(SiloId::of('SILO-RCV')), Timestamp::parse('2026-12-01T10:00:00Z'), Timestamp::parse('2026-12-01T09:59:00Z'), false);
        $reports->save($report->toContract());
        foreach (RecoveryReport::ACCESS_REQUIRES as $check) {
            $report->pass($check);
        }
        $report->enable('access', Timestamp::parse('2026-12-01T10:30:00Z'));
        $reports->save($report->toContract());

        $rows = $hub->query("SELECT silo_id, report->>'service_restored_at' AS restored FROM silokit_recovery_reports")->fetchAll();
        self::assertSame([['silo_id' => 'SILO-RCV', 'restored' => '2026-12-01T10:30:00Z']], $rows);
    }

    public function testTheLatestReportPerSiloDecidesTheRecoveryPause(): void
    {
        $hub = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        $reports = new PgRecoveryReports($hub);
        $pause = new \SiloKit\Core\Recovery\ReportRecoveryPause($reports);
        $first = RecoveryReport::start(Scope::silo(SiloId::of('SILO-PSE')), Timestamp::parse('2026-12-01T10:00:00Z'), Timestamp::parse('2026-12-01T09:59:00Z'), false);
        foreach (RecoveryReport::ACCESS_REQUIRES as $check) {
            $first->pass($check);
        }
        $first->enable('access', Timestamp::parse('2026-12-01T10:30:00Z'));
        $reports->save($first->toContract());
        self::assertTrue($pause->paused(SiloId::of('SILO-PSE'), 'payout'));

        $next = RecoveryReport::continueFrom($first->toContract());
        foreach (RecoveryReport::CHECKS as $check) {
            if ($next->check($check) !== 'passed') {
                $next->pass($check);
            }
        }
        $next->enable('payout', Timestamp::parse('2026-12-01T11:00:00Z'));
        $reports->save($next->toContract());
        self::assertSame($next->recoveryId->value, $reports->latest(SiloId::of('SILO-PSE'))['recovery_id']);
        self::assertFalse($pause->paused(SiloId::of('SILO-PSE'), 'payout'));
        self::assertNull($reports->latest(SiloId::of('SILO-NEVER-RESTORED')));
    }

    public function testHubEventsAreRelayedOnceWithHubReceipts(): void
    {
        $hub = self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
        $hub->exec("INSERT INTO silokit_hub_outbox (event_id, event) VALUES
            ('evt_01J00000000000000000000HB1', '{\"event_id\":\"evt_01J00000000000000000000HB1\",\"event_type\":\"SiloSuspended\"}'::jsonb)");
        $seen = [];
        $consumer = new class($seen) implements Consumer {
            public function __construct(private array &$seen)
            {
            }

            public function name(): string
            {
                return 'ops.notifier';
            }

            public function subscribesTo(): array
            {
                return ['SiloSuspended'];
            }

            public function handle(array $envelope, EventTransaction $tx): void
            {
                $tx->run($this->name(), $envelope['event_id'], function (\PDO $pdo) use ($envelope): void {
                    $this->seen[] = $envelope['event_id'];
                });
            }
        };
        $dispatcher = new Dispatcher([$consumer], static fn (array $e): EventTransaction => PgEventTransaction::hub($hub));
        $relay = new OutboxRelay(PgOutboxStore::hub($hub), $dispatcher);

        self::assertSame(['published' => 1, 'retried' => 0, 'dead_lettered' => 0], $relay->runOnce());
        self::assertSame(0, array_sum($relay->runOnce()));
        // A duplicate delivery (e.g. replay after recovery) is skipped by the Hub receipt.
        $dispatcher->publish(['event_id' => 'evt_01J00000000000000000000HB1', 'event_type' => 'SiloSuspended']);
        self::assertSame(['evt_01J00000000000000000000HB1'], $seen);
        self::assertSame(1, (int) $hub->query('SELECT count(*) FROM silokit_hub_consumer_receipts')->fetchColumn());
    }
}
