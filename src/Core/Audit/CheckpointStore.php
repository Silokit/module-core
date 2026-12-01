<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

/**
 * Independent, write-once storage for signed checkpoints (for example an object-lock bucket in a
 * different failure domain from the audit database). A checkpoint can't be overwritten or deleted.
 */
interface CheckpointStore
{
    /** Where put() will store this checkpoint. It's signed, so it's decided before signing. */
    public function locationFor(array $stream, string $sequence): string;

    /** @param array<string, mixed> $checkpoint @throws \RuntimeException if that location already holds one */
    public function put(array $checkpoint): void;

    /** @return array<string, mixed>|null the newest checkpoint for the stream */
    public function latest(array $stream): ?array;
}
