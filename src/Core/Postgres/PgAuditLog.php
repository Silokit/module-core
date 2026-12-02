<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Audit\AuditLog;
use SiloKit\Core\Audit\AuditSequenceConflict;

/**
 * Silo audit stream in `silokit_audit_records`. Call only inside a SiloTransaction for the same
 * Silo: row-level security hides and refuses every other Silo's rows. The primary key
 * (stream_key, sequence) turns a lost race into AuditSequenceConflict; triggers refuse UPDATE,
 * DELETE and TRUNCATE.
 */
final class PgAuditLog implements AuditLog
{
    private const UNIQUE_VIOLATION = '23505';

    public function __construct(private readonly \PDO $pdo)
    {
    }

    public function head(Scope $stream): ?array
    {
        // ORDER BY the numeric column, qualified: the text alias would sort '9' after '10' and jam the
        // stream at its tenth record.
        $q = $this->pdo->prepare('SELECT r.sequence::text AS sequence, r.hash FROM silokit_audit_records r WHERE r.stream_key = :s ORDER BY r.sequence DESC LIMIT 1');
        $q->execute(['s' => self::key($stream)]);
        $row = $q->fetch();

        return $row === false ? null : ['sequence' => $row['sequence'], 'hash' => $row['hash']];
    }

    public function append(Scope $stream, array $record): void
    {
        if ($stream->isHub()) {
            throw new \LogicException('The Hub audit stream lives in the Hub database.');
        }
        try {
            $this->pdo->prepare(
                'INSERT INTO silokit_audit_records (silo_id, stream_key, sequence, audit_id, record, hash, previous_hash)
                 VALUES (:silo, :stream, :sequence::numeric, :audit_id, :record::jsonb, :hash, :previous)',
            )->execute([
                'silo' => $stream->siloId->value,
                'stream' => self::key($stream),
                'sequence' => $record['sequence'],
                'audit_id' => $record['audit_id'],
                'record' => json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                'hash' => $record['hash'],
                'previous' => $record['previous_hash'],
            ]);
        } catch (\PDOException $e) {
            if ($e->getCode() === self::UNIQUE_VIOLATION) {
                throw new AuditSequenceConflict('Sequence already taken.', 0, $e);
            }
            throw $e;
        }
    }

    /**
     * Records in order, decoded with JSON objects kept as objects so hashes verify.
     *
     * @return list<array<string, mixed>>
     */
    public function read(Scope $stream, string $fromSequence = '1', int $limit = 1000): array
    {
        $q = $this->pdo->prepare('SELECT record::text AS record FROM silokit_audit_records
            WHERE stream_key = :s AND sequence >= :from::numeric ORDER BY sequence LIMIT :limit');
        $q->bindValue('s', self::key($stream));
        $q->bindValue('from', $fromSequence);
        $q->bindValue('limit', $limit, \PDO::PARAM_INT);
        $q->execute();

        return array_map(static fn (array $r): array => get_object_vars(json_decode($r['record'], false, flags: JSON_THROW_ON_ERROR)), $q->fetchAll());
    }

    private static function key(Scope $s): string
    {
        return 'silo:' . $s->siloId;
    }
}
