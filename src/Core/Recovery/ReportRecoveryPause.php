<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Recovery\RecoveryPause;

/**
 * The `not_in_recovery_pause` guard from the Silo's latest recovery report (spec 12.2.2). A Silo that
 * was never restored isn't paused. After a restore, an operation is paused until the report enables it.
 * Fails closed: an unknown operation, a malformed report or an unreadable store means paused.
 */
final class ReportRecoveryPause implements RecoveryPause
{
    public function __construct(private readonly RecoveryReports $reports)
    {
    }

    public function paused(SiloId $siloId, string $operation): bool
    {
        if (!\in_array($operation, RecoveryReport::OPERATIONS, true)) {
            return true;
        }
        try {
            $report = $this->reports->latest($siloId);
            if ($report === null) {
                return false;
            }
            foreach ($report['operations'] as $op) {
                if ($op['operation'] === $operation) {
                    return $op['enabled'] !== true;
                }
            }

            return true;
        } catch (\Throwable) {
            return true;
        }
    }
}
