<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

use SiloKit\Contracts\Idempotency\Scope;

/**
 * Storage port for one append-only audit stream per scope (Hub or one Silo, spec 9.1).
 * Implementations must make append() fail when `sequence` is not exactly head + 1 (a uniqueness
 * constraint on (stream, sequence) does this), and must never update or delete records.
 */
interface AuditLog
{
    /** @return array{sequence: string, hash: string}|null the last record of the stream */
    public function head(Scope $stream): ?array;

    /**
     * @param array<string, mixed> $record a complete contract audit record, including hash
     * @throws AuditSequenceConflict when another writer appended first
     */
    public function append(Scope $stream, array $record): void;
}
