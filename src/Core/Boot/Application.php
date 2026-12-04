<?php

declare(strict_types=1);

namespace SiloKit\Core\Boot;

use SiloKit\Contracts\Identity\PersonDirectory;
use SiloKit\Contracts\Policy\PolicyInstallations;
use SiloKit\Core\Change\SensitiveChanges;
use SiloKit\Core\Config\AppConfig;
use SiloKit\Core\Kernel;
use SiloKit\Core\SiloKit;

/**
 * A booted application: its kernel (contexts, Policy, units of work), its facade, sensitive-change
 * approvals, the Hub's PERSON directory and the Silo's Policy installations (adoption track T1.2).
 */
final class Application
{
    public function __construct(
        public readonly Kernel $kernel,
        public readonly AppConfig $config,
        public readonly SensitiveChanges $changes,
        public readonly ?PersonDirectory $persons = null,
        public readonly ?PolicyInstallations $policies = null,
    ) {
    }

    public function facade(string $siloId): SiloKit
    {
        return $this->kernel->facade($siloId);
    }
}
