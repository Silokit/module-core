<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Postgres\PgAuditLog;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Spec 14.4: cross-Silo access is blocked; connection pooling cannot leak Silo context. */
final class SiloIsolationTest extends PgTestCase
{
    private function audit(string $silo): void
    {
        $context = self::context($silo);
        self::tx()->run($context, fn (\PDO $pdo) => (new AuditRecorder(new PgAuditLog($pdo), new FixedClock()))
            ->record($context, 'CREATE', 'order', null, AuditResult::Success));
    }

    public function testRowsOfAnotherSiloAreInvisibleAndUnwritable(): void
    {
        $this->audit('SILO-A');
        $this->audit('SILO-A');
        $this->audit('SILO-B');

        $count = fn (string $silo): int => (int) self::tx()->run(self::context($silo), fn (\PDO $pdo) => $pdo->query('SELECT count(*) FROM silokit_audit_records')->fetchColumn());
        self::assertSame(2, $count('SILO-A'));
        self::assertSame(1, $count('SILO-B'));

        $this->expectException(\PDOException::class); // row-level security WITH CHECK
        self::tx()->run(self::context('SILO-B'), fn (\PDO $pdo) => (new PgAuditLog($pdo))->append(Scope::silo(SiloId::of('SILO-A')),
            ['sequence' => '99', 'audit_id' => 'aud_01J0000000000000000000000Z', 'hash' => 'sha256:' . str_repeat('0', 64), 'previous_hash' => null]));
    }

    public function testNoContextMeansNoRows(): void
    {
        $this->audit('SILO-C');
        $pdo = self::appConnections()->get('silo_main');
        self::assertSame(0, (int) $pdo->query('SELECT count(*) FROM silokit_audit_records')->fetchColumn());
    }

    public function testPooledConnectionCarriesNoContextAfterCommitOrRollback(): void
    {
        $connections = self::appConnections();
        $tx = self::tx($connections);
        $pdo = $connections->get('silo_main');
        $tx->run(self::context('SILO-D'), fn (\PDO $p) => (new AuditRecorder(new PgAuditLog($p), new FixedClock()))
            ->record(self::context('SILO-D'), 'CREATE', 'order', null, AuditResult::Success));

        self::assertSame('', (string) $pdo->query("SELECT current_setting('silokit.silo_id', true)")->fetchColumn());
        self::assertSame(0, (int) $pdo->query('SELECT count(*) FROM silokit_audit_records')->fetchColumn());

        try {
            $tx->run(self::context('SILO-D'), function (): never { throw new \RuntimeException('boom'); });
        } catch (\RuntimeException) {
        }
        self::assertFalse($pdo->inTransaction());
        self::assertSame('', (string) $pdo->query("SELECT current_setting('silokit.silo_id', true)")->fetchColumn());

        // The next request on the same pooled connection sees only its own Silo.
        self::assertSame(0, (int) $tx->run(self::context('SILO-E'), fn (\PDO $p) => $p->query('SELECT count(*) FROM silokit_audit_records')->fetchColumn()));
    }
}
