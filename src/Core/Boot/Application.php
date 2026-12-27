<?php

declare(strict_types=1);

namespace SiloKit\Core\Boot;

use SiloKit\Contracts\Database\SiloWork;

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
        /** D68: erasing PERSONs; register the application's erasers here, apply() from a worker. */
        public readonly ?\SiloKit\Core\Identity\PersonErasures $erasures = null,
        /** D70: deletes the expired rows of the application's expiring append-only tables. */
        public readonly ?\SiloKit\Contracts\Database\AppendOnlyExpiry $expiry = null,
    ) {
    }

    public function facade(string $siloId): SiloKit
    {
        return $this->kernel->facade($siloId);
    }

    /**
     * Core's Silo unit of work, for the application's own tables (D53; framework-integration §8): run its
     * work with a resolved SiloContext; the transaction is set to that Silo, Policy is read inside it, and
     * its audit records and outbox events commit with the application's rows. The transaction's connection
     * is the approved adapter for the application's `<id>_` tables only.
     */
    public function work(): SiloWork
    {
        return $this->kernel->work();
    }
}
