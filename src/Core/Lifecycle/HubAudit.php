<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Audit\AuditLog;
use SiloKit\Core\Audit\AuditRecorder;

/** The Hub audit record for a SiloChange (spec 9.1, 9.2). Called inside the change's Hub transaction. */
final class HubAudit
{
    public static function record(SiloChange $change, AuditLog $hubLog, Clock $clock): void
    {
        if ($change->actor === null) {
            throw new \LogicException('A Silo change needs its actor for the Hub audit record.');
        }
        (new AuditRecorder($hubLog, $clock))->recordToStream(
            Scope::hub(), $change->actor, $change->siloId, $change->action, 'silo', $change->siloId->value, AuditResult::Success,
            $change->reason,
            ['status' => $change->from, 'registry_version' => $change->expectedVersion],
            ['status' => $change->to, 'registry_version' => $change->expectedVersion + 1]
                + ($change->controlEntryId !== null ? ['control_entry_id' => $change->controlEntryId->value] : [])
                + ($change->tombstone !== null ? ['tombstone_id' => $change->tombstone->tombstoneId->value] : []),
        );
    }
}
