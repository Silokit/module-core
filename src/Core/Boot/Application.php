<?php

declare(strict_types=1);

namespace SiloKit\Core\Boot;

use SiloKit\Core\Change\SensitiveChanges;
use SiloKit\Core\Config\AppConfig;
use SiloKit\Core\Kernel;
use SiloKit\Core\SiloKit;

/** A booted application: its kernel (contexts, Policy, units of work), its facade, and sensitive-change approvals. */
final class Application
{
    public function __construct(public readonly Kernel $kernel, public readonly AppConfig $config, public readonly SensitiveChanges $changes)
    {
    }

    public function facade(string $siloId): SiloKit
    {
        return $this->kernel->facade($siloId);
    }
}
