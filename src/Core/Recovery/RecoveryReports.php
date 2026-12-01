<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

/** Hub storage for recovery reports; save() is an upsert by recovery_id. */
interface RecoveryReports
{
    /** @param array<string, mixed> $report contract security/recovery-report */
    public function save(array $report): void;
}
