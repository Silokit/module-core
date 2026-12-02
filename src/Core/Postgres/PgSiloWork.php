<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\SiloWork;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Event\Outbox;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Policy\PolicyDecision;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyStore;
use SiloKit\Core\Policy\StoredPolicy;

/**
 * SiloWork on PostgreSQL: one SiloTransaction whose Audit records and Outbox events go through the
 * same connection. Audit appends to a Silo's stream are serialized for the transaction's lifetime
 * (advisory lock) so concurrent financial work can't collide on the hash chain inside a transaction,
 * where a conflict would abort everything. Serialization failures and deadlocks retry the whole unit,
 * at most $attempts times (spec 6.9).
 *
 * It is also an Authorization, and modules should use it as theirs. Inside run(), Policy is read and
 * allowed sensitive decisions are audited through the work's own transaction: a separate session would
 * either be refused (one transaction per pooled connection) or wait on this transaction's audit-stream
 * lock forever. Denials are queued and audited right after the transaction ends, in their own
 * transaction, so they are recorded even when the work rolls back. Outside run(), the standalone
 * Authorizer answers.
 */
final class PgSiloWork implements SiloWork, Authorization
{
    private const RETRYABLE = ['40001', '40P01'];

    private ?Authorizer $current = null;
    /** @var list<list<mixed>> audit records of denials, written after the transaction ends */
    private array $denials = [];

    public function __construct(
        private readonly SiloTransaction $transactions,
        private readonly Clock $clock,
        private readonly int $attempts = 3,
        private readonly ?Authorization $standalone = null,
        private readonly ?AuditWriter $denialAudit = null,
        private readonly ?SecuritySignals $signals = null,
    ) {
        if ($attempts < 1) {
            throw new \InvalidArgumentException('At least one attempt.');
        }
    }

    public function authorize(PolicyRequest $request, bool $sensitive = false): PolicyDecision
    {
        $authorizer = $this->current ?? $this->standalone ?? throw new \LogicException('No Authorization outside a unit of work.');

        return $authorizer->authorize($request, $sensitive);
    }

    public function run(SiloContext $context, callable $work): mixed
    {
        if ($this->current !== null) {
            throw new \LogicException('A unit of work is already running; nested work would split its transaction.');
        }
        try {
            for ($attempt = 1; ; ++$attempt) {
                $this->denials = [];
                try {
                    return $this->transactions->run($context, function (\PDO $pdo) use ($context, $work): mixed {
                        $audit = new AuditRecorder(new PgLockedAuditLog($pdo), $this->clock);
                        $this->current = new Authorizer(new StoredPolicy($this->policiesOn($pdo)), $this->deferringDenials($audit), $this->signals);

                        return $work(new class ($pdo, $audit, new PgOutbox($pdo, $context->siloId)) implements WorkTransaction {
                            public function __construct(private readonly \PDO $pdo, private readonly AuditWriter $audit, private readonly Outbox $outbox)
                            {
                            }

                            public function connection(): \PDO
                            {
                                return $this->pdo;
                            }

                            public function audit(): AuditWriter
                            {
                                return $this->audit;
                            }

                            public function outbox(): Outbox
                            {
                                return $this->outbox;
                            }
                        });
                    });
                } catch (\PDOException $e) {
                    if ($attempt >= $this->attempts || !\in_array((string) $e->getCode(), self::RETRYABLE, true)) {
                        throw $e;
                    }
                } finally {
                    $this->current = null;
                }
            }
        } finally {
            $this->flushDenials();
        }
    }

    /** The Silo's active policy, read through this transaction's connection. */
    private function policiesOn(\PDO $pdo): PolicyStore
    {
        return new class ($pdo) implements PolicyStore {
            public function __construct(private readonly \PDO $pdo)
            {
            }

            public function activeFor(SiloContext $context): ?PolicyDocument
            {
                $json = $this->pdo->query('SELECT document::text FROM silokit_policy_documents WHERE active LIMIT 1')->fetchColumn();

                return $json === false ? null : PolicyDocument::fromContract(json_decode((string) $json, true, flags: JSON_THROW_ON_ERROR));
            }
        };
    }

    /** Allowed decisions go to this transaction's audit; denials wait until it ends. */
    private function deferringDenials(AuditWriter $inTransaction): AuditWriter
    {
        $queue = function (array $record): void {
            $this->denials[] = $record;
        };

        return new class ($inTransaction, $queue) implements AuditWriter {
            public function __construct(private readonly AuditWriter $inTransaction, private readonly \Closure $queue)
            {
            }

            public function record(SiloContext $context, string $action, string $resourceType, ?string $resourceId, AuditResult $result,
                ?string $reason = null, ?array $before = null, ?array $after = null, ?Effect $decision = null, ?string $policyVersion = null): string
            {
                if ($result === AuditResult::Denied) {
                    ($this->queue)(\func_get_args());

                    return 'pending'; // written, with its own id, right after the transaction ends
                }

                return $this->inTransaction->record($context, $action, $resourceType, $resourceId, $result, $reason, $before, $after, $decision, $policyVersion);
            }
        };
    }

    private function flushDenials(): void
    {
        $denials = $this->denials;
        $this->denials = [];
        foreach ($denials as $args) {
            try {
                $this->denialAudit?->record(...$args);
            } catch (\Throwable) {
                // The denial stands either way; an audit outage is alerted by the audit writer itself.
            }
        }
    }
}
