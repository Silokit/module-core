<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Identifier\SiloId;

/** Hub storage for recovery reports; save() is an upsert by recovery_id. */
interface RecoveryReports
{
    /** @param array<string, mixed> $report contract security/recovery-report */
    public function save(array $report): void;

    /** @return array<string, mixed>|null the most recent report for this Silo */
    public function latest(SiloId $siloId): ?array;
}
