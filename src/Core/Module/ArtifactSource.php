<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

/** Fetches an exact module release and unpacks it for inspection. */
interface ArtifactSource
{
    public function fetch(string $name, string $version): Artifact;
}
