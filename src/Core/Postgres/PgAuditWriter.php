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
 * caller's business transaction rolls back. It takes the Silo stream's lock like a unit of work does,
 * and waits for it at most LOCK_TIMEOUT: a writer that waits on a transaction its own request still
 * holds open would otherwise hang forever. Timing out is an audit outage (AUDIT_UNAVAILABLE), never an
 * unaudited success.
 */
final class PgAuditWriter implements AuditWriter
{
    public const LOCK_TIMEOUT = '5s';

    public function __construct(private readonly SiloTransaction $tx, private readonly Clock $clock)
    {
    }

    public function record(SiloContext $context, string $action, string $resourceType, ?string $resourceId, AuditResult $result,
        ?string $reason = null, ?array $before = null, ?array $after = null, ?Effect $decision = null, ?string $policyVersion = null): string
    {
        return $this->tx->run($context, function (\PDO $pdo) use ($context, $action, $resourceType, $resourceId, $result, $reason, $before, $after, $decision, $policyVersion): string {
            $pdo->exec("SET LOCAL lock_timeout = '" . self::LOCK_TIMEOUT . "'");

            return (new AuditRecorder(new PgLockedAuditLog($pdo), $this->clock))
                ->record($context, $action, $resourceType, $resourceId, $result, $reason, $before, $after, $decision, $policyVersion);
        });
    }
}
