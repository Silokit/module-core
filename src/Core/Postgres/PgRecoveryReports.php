<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Recovery\RecoveryReports;

/** Recovery reports in the Hub (hub migration 0004). */
final class PgRecoveryReports implements RecoveryReports
{
    public function __construct(private readonly \PDO $hub)
    {
    }

    public function save(array $report): void
    {
        $this->hub->prepare('INSERT INTO silokit_recovery_reports (recovery_id, silo_id, report)
            VALUES (:id, :silo, :report::jsonb)
            ON CONFLICT (recovery_id) DO UPDATE SET report = EXCLUDED.report, updated_at = now()')->execute([
            'id' => $report['recovery_id'],
            'silo' => $report['scope']['silo_id'] ?? null,
            'report' => json_encode($report, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
        ]);
    }

    public function latest(SiloId $siloId): ?array
    {
        // Recovery ids are time-ordered, so the newest report sorts last.
        $q = $this->hub->prepare('SELECT report::text FROM silokit_recovery_reports WHERE silo_id = :s ORDER BY recovery_id DESC LIMIT 1');
        $q->execute(['s' => $siloId->value]);
        $json = $q->fetchColumn();

        return $json === false ? null : json_decode((string) $json, true, 32, JSON_THROW_ON_ERROR);
    }
}
