<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Audit\AuditLog;
use SiloKit\Core\Audit\AuditSequenceConflict;

/** The Hub audit stream (silokit_hub_audit_records, hub migration 0003). */
final class PgHubAuditLog implements AuditLog
{
    public function __construct(private readonly \PDO $hub)
    {
    }

    public function head(Scope $stream): ?array
    {
        self::hubOnly($stream);
        // ORDER BY the numeric column, qualified: the text alias would sort '9' after '10'.
        $row = $this->hub->query("SELECT r.sequence::text AS sequence, r.hash FROM silokit_hub_audit_records r ORDER BY r.sequence DESC LIMIT 1")->fetch();

        return $row === false ? null : ['sequence' => $row['sequence'], 'hash' => $row['hash']];
    }

    public function append(Scope $stream, array $record): void
    {
        self::hubOnly($stream);
        try {
            $this->hub->prepare('INSERT INTO silokit_hub_audit_records (sequence, audit_id, silo_id, record, hash, previous_hash)
                VALUES (:sequence::numeric, :audit_id, :silo, :record::jsonb, :hash, :previous)')->execute([
                'sequence' => $record['sequence'], 'audit_id' => $record['audit_id'], 'silo' => $record['silo_id'],
                'record' => json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                'hash' => $record['hash'], 'previous' => $record['previous_hash'],
            ]);
        } catch (\PDOException $e) {
            if ($e->getCode() === '23505') {
                throw new AuditSequenceConflict('Sequence already taken.', 0, $e);
            }
            throw $e;
        }
    }

    private static function hubOnly(Scope $stream): void
    {
        if (!$stream->isHub()) {
            throw new \LogicException('Silo audit streams live in the Silo database.');
        }
    }
}
