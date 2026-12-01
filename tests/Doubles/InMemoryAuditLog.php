<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Audit\AuditLog;
use SiloKit\Core\Audit\AuditSequenceConflict;

/** Test double. Stores each record as canonical JSON text, like a real append-only table would. */
final class InMemoryAuditLog implements AuditLog
{
    /** @var array<string, list<string>> */
    public array $streams = [];
    public int $conflictsToInject = 0;
    public bool $down = false;

    public function head(Scope $stream): ?array
    {
        if ($this->down) {
            throw new \RuntimeException('audit store unreachable');
        }
        $records = $this->streams[self::key($stream)] ?? [];
        if ($records === []) {
            return null;
        }
        $last = $records[array_key_last($records)];
        $r = json_decode($last, false, flags: JSON_THROW_ON_ERROR);

        return ['sequence' => $r->sequence, 'hash' => $r->hash];
    }

    public function append(Scope $stream, array $record): void
    {
        if ($this->conflictsToInject > 0) {
            --$this->conflictsToInject;
            // Another writer appended first: simulate it by moving the head.
            $this->streams[self::key($stream)][] = json_encode(['sequence' => $record['sequence'], 'hash' => 'sha256:' . str_repeat('f', 64)]);
            throw new AuditSequenceConflict();
        }
        $this->streams[self::key($stream)][] = json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /** Records decoded the way a verifier must: JSON objects stay objects. @return list<array<string, mixed>> */
    public function records(Scope $stream): array
    {
        return array_map(static fn (string $j): array => get_object_vars(json_decode($j, false, flags: JSON_THROW_ON_ERROR)), $this->streams[self::key($stream)] ?? []);
    }

    private static function key(Scope $s): string
    {
        return $s->isHub() ? 'hub' : 'silo:' . $s->siloId;
    }
}
