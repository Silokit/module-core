<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

/**
 * Write-once checkpoints in a local directory: one JSON file per (stream, sequence), created with
 * O_EXCL and made read-only. For basic self-hosted installs. Put the directory on a different disk
 * or host from the audit database, ideally with filesystem- or storage-level immutability; for
 * production prefer object-lock storage behind the same interface.
 */
final class FileCheckpointStore implements CheckpointStore
{
    public function __construct(private readonly string $directory)
    {
    }

    public function locationFor(array $stream, string $sequence): string
    {
        if (preg_match('/^[1-9][0-9]*$/D', $sequence) !== 1) {
            throw new \InvalidArgumentException('Invalid checkpoint sequence.');
        }

        return 'file://' . $this->streamDir($stream) . '/' . str_pad($sequence, 20, '0', STR_PAD_LEFT) . '.json';
    }

    public function put(array $checkpoint): void
    {
        $file = substr((string) $checkpoint['immutable_copy_ref'], \strlen('file://'));
        if ('file://' . $file !== $this->locationFor($checkpoint['stream'], (string) $checkpoint['sequence'])) {
            throw new \RuntimeException('Checkpoint location does not belong to this store.');
        }
        if (!is_dir(\dirname($file)) && !mkdir(\dirname($file), 0750, true) && !is_dir(\dirname($file))) {
            throw new \RuntimeException('Cannot create the checkpoint directory.');
        }
        $h = @fopen($file, 'x'); // fails if it exists: never overwrite
        if ($h === false) {
            throw new \RuntimeException('A checkpoint already exists at this location.');
        }
        $json = json_encode($checkpoint, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        if (fwrite($h, $json . "\n") === false || !fflush($h) || !fclose($h) || !chmod($file, 0444)) {
            throw new \RuntimeException('Checkpoint could not be written completely.');
        }
    }

    public function latest(array $stream): ?array
    {
        $files = glob($this->streamDir($stream) . '/*.json') ?: [];
        if ($files === []) {
            return null;
        }
        sort($files, SORT_STRING); // zero-padded sequence: lexical order is numeric order

        return json_decode((string) file_get_contents(end($files)), true, flags: JSON_THROW_ON_ERROR);
    }

    /** @param array<string, mixed> $stream */
    private function streamDir(array $stream): string
    {
        $name = match ($stream['type'] ?? null) {
            'hub' => 'hub',
            'silo' => preg_match('/^SILO-[A-Z0-9]+(-[A-Z0-9]+)*$/D', (string) ($stream['silo_id'] ?? '')) === 1
                ? 'silo-' . $stream['silo_id']
                : throw new \InvalidArgumentException('Invalid Silo stream.'),
            default => throw new \InvalidArgumentException('Invalid stream.'),
        };

        return rtrim($this->directory, '/') . '/' . $name;
    }
}
