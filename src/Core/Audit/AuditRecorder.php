<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Time\Clock;

/**
 * Writes contract audit records (schemas/audit/record) to the Silo's stream: every field present,
 * null meaning explicitly absent, chained by previous_hash, sequence = head + 1, hash over the RFC
 * 8785 form without "hash". before/after are redacted against never-log as a backstop.
 * Any storage failure becomes AUDIT_UNAVAILABLE so sensitive callers fail closed.
 */
final class AuditRecorder implements AuditWriter
{
    private const MAX_ATTEMPTS = 5;

    public function __construct(private readonly AuditLog $log, private readonly Clock $clock)
    {
    }

    public function record(
        SiloContext $context,
        string $action,
        string $resourceType,
        ?string $resourceId,
        AuditResult $result,
        ?string $reason = null,
        ?array $before = null,
        ?array $after = null,
        ?Effect $decision = null,
        ?string $policyVersion = null,
    ): string {
        return $this->recordToStream(Scope::silo($context->siloId), $context, $context->siloId, $action, $resourceType, $resourceId,
            $result, $reason, $before, $after, $decision, $policyVersion);
    }

    /**
     * Writes to an explicit stream, e.g. the Hub stream for a platform operator's change to another
     * Silo: the actor stays the operator (in their own Silo); `silo_id` is the Silo the record is about.
     *
     * @param array<string, mixed>|null $before
     * @param array<string, mixed>|null $after
     */
    public function recordToStream(
        Scope $stream,
        SiloContext $context,
        ?SiloId $subjectSilo,
        string $action,
        string $resourceType,
        ?string $resourceId,
        AuditResult $result,
        ?string $reason = null,
        ?array $before = null,
        ?array $after = null,
        ?Effect $decision = null,
        ?string $policyVersion = null,
    ): string {
        $p = $context->principal;
        $actor = $p->isService()
            ? ['kind' => 'service_principal', 'service_principal_id' => $p->servicePrincipalId->value, 'silo_id' => $context->siloId->value]
            : ['kind' => 'persona', 'person_id' => $p->personId->value, 'persona_id' => $p->personaId->value,
                'silo_id' => $context->siloId->value, 'role' => implode(',', $context->roles), 'attributes' => new \stdClass()];

        try {
            for ($attempt = 1; ; ++$attempt) {
                $head = $this->log->head($stream);
                $record = [
                    'audit_id' => Id::generate(IdType::Audit)->value,
                    'stream' => $stream->toContract(),
                    'sequence' => $head === null ? '1' : bcadd($head['sequence'], '1', 0),
                    'occurred_at' => $this->clock->now()->toString(),
                    'actor' => $actor,
                    'person_id' => $p->personId?->value,
                    'persona_id' => $p->personaId?->value,
                    'service_principal_id' => $p->servicePrincipalId?->value,
                    'silo_id' => $subjectSilo?->value,
                    'action' => $action,
                    'resource' => ['type' => $resourceType, 'id' => $resourceId],
                    'request_id' => $context->requestId->value,
                    'correlation_id' => $context->correlationId->value,
                    'before' => self::object(Redactor::redact($before)),
                    'after' => self::object(Redactor::redact($after)),
                    'reason' => $reason,
                    'decision' => $decision?->value,
                    'policy_version' => $policyVersion,
                    'result' => $result->value,
                    'security_context' => $context->security->toContract(),
                    'previous_hash' => $head['hash'] ?? null,
                ];
                $record['hash'] = AuditChain::hash($record);

                try {
                    $this->log->append($stream, $record);

                    return $record['audit_id'];
                } catch (AuditSequenceConflict $conflict) {
                    if ($attempt >= self::MAX_ATTEMPTS) {
                        throw $conflict;
                    }
                }
            }
        } catch (\Throwable $e) {
            throw new SiloKitException(ErrorCode::AuditUnavailable, 'Audit record could not be written.', $e);
        }
    }

    /** An empty array is a JSON object here, never a list. */
    private static function object(mixed $value): mixed
    {
        return $value === [] ? new \stdClass() : $value;
    }
}
