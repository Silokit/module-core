<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Recovery\RecoveryStorage;

/**
 * Post-restore reconciliation on the placement's maintenance connection, inside a transaction that
 * sets the Silo context (row-level security is forced). UNTESTED against PostgreSQL until CI runs.
 */
final class PgRecoveryStorage implements RecoveryStorage
{
    /** @param array<string, string> $maintenanceConnections placement_ref => connection name */
    public function __construct(private readonly PgConnections $connections, private readonly array $maintenanceConnections)
    {
    }

    public function reconcileIdempotency(SiloId $siloId, string $placementRef): int
    {
        return $this->inSilo($siloId, $placementRef, static fn (\PDO $pdo): int => $pdo->exec(
            "UPDATE silokit_idempotency_records SET status = 'needs_reconciliation' WHERE status = 'in_progress'"));
    }

    public function reconcileOutbox(SiloId $siloId, string $placementRef): int
    {
        return $this->inSilo($siloId, $placementRef, static fn (\PDO $pdo): int => $pdo->exec(
            "UPDATE silokit_outbox_messages SET status = 'pending', lease_until = NULL, lease_token = NULL, next_attempt_at = now()
              WHERE status = 'publishing'"));
    }

    public function auditStream(SiloId $siloId, string $placementRef): array
    {
        return $this->inSilo($siloId, $placementRef, static fn (\PDO $pdo): array => array_map(
            static fn (array $r): array => get_object_vars(json_decode($r['record'], false, flags: JSON_THROW_ON_ERROR)),
            $pdo->query('SELECT record::text AS record FROM silokit_audit_records ORDER BY sequence')->fetchAll()));
    }

    private function inSilo(SiloId $siloId, string $placementRef, callable $work): mixed
    {
        $name = $this->maintenanceConnections[$placementRef] ?? throw new \RuntimeException("No maintenance connection for placement '{$placementRef}'.");
        $pdo = $this->connections->get($name);
        $pdo->beginTransaction();
        try {
            $pdo->prepare("SELECT set_config('silokit.silo_id', :silo, true)")->execute(['silo' => $siloId->value]);
            $result = $work($pdo);
            $pdo->commit();

            return $result;
        } catch (\Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }
}
