<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

/** A fetched module release. The installer computes the archive digest itself; it never trusts a claimed one. */
final class Artifact
{
    /**
     * @param array<string, mixed> $provenance contracts module/release-provenance
     * @param array<string, mixed> $manifest contracts module/manifest
     */
    public function __construct(
        public readonly string $archivePath,
        public readonly string $sourceDirectory,
        public readonly array $provenance,
        public readonly array $manifest,
    ) {
    }
}
