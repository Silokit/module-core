<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Core\Recovery\RecoveryReports;

/** Recovery reports in the Hub (hub migration 0004). UNTESTED against PostgreSQL until CI runs. */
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
}
