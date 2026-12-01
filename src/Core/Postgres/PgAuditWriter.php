<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Database\SiloTransaction;

/**
 * Writes each audit record in its own Silo transaction, so a denial stays recorded even when the
 * caller's business transaction rolls back. UNTESTED against PostgreSQL until CI runs.
 */
final class PgAuditWriter implements AuditWriter
{
    public function __construct(private readonly SiloTransaction $tx, private readonly Clock $clock)
    {
    }

    public function record(SiloContext $context, string $action, string $resourceType, ?string $resourceId, AuditResult $result,
        ?string $reason = null, ?array $before = null, ?array $after = null, ?Effect $decision = null, ?string $policyVersion = null): string
    {
        return $this->tx->run($context, fn (\PDO $pdo): string => (new AuditRecorder(new PgAuditLog($pdo), $this->clock))
            ->record($context, $action, $resourceType, $resourceId, $result, $reason, $before, $after, $decision, $policyVersion));
    }
}
