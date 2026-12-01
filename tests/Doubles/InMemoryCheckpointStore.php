<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Core\Audit\CheckpointStore;

final class InMemoryCheckpointStore implements CheckpointStore
{
    /** @var array<string, array<string, mixed>> */
    public array $objects = [];

    public function locationFor(array $stream, string $sequence): string
    {
        return 'objectlock://audit/' . ($stream['silo_id'] ?? 'hub') . "/{$sequence}";
    }

    public function put(array $checkpoint): void
    {
        if (isset($this->objects[$checkpoint['immutable_copy_ref']])) {
            throw new \RuntimeException('Write-once location already used.');
        }
        $this->objects[$checkpoint['immutable_copy_ref']] = $checkpoint;
    }

    public function latest(array $stream): ?array
    {
        $mine = array_filter($this->objects, static fn (array $c): bool => $c['stream'] == $stream);
        usort($mine, static fn (array $a, array $b): int => bccomp($b['sequence'], $a['sequence'], 0));

        return $mine[0] ?? null;
    }
}
