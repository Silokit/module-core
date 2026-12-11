<?php

declare(strict_types=1);

namespace SiloKit\Core\Boot;

use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Change\ApprovedChanges;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\SiloWork;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Database\HubWork;
use SiloKit\Contracts\Identity\PersonDirectory;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Module\HubServices;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Recovery\RecoveryPause;
use SiloKit\Contracts\Security\FreezeCheck;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Contracts\Security\SecurityExtension;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Kernel;
use SiloKit\Core\Postgres\PgHubWork;
use SiloKit\Core\Postgres\PgPersonDirectory;
use SiloKit\Core\Silo\Placements;
use SiloKit\Core\Silo\SiloRegistry;

/**
 * Core's Services for one module at boot (D36). Freeze checks and signals come from the security
 * module once it has booted; without it, freeze checks fail closed and signals allow (the Registry
 * refuses to boot without security where it is mandatory).
 */
final class ModuleServices implements HubServices
{
    private ?HubWork $hubWork = null;
    private ?PersonDirectory $persons = null;

    /** @param array<string, mixed> $config @param \ArrayObject<string, \SiloKit\Contracts\Module\Extension> $booted */
    public function __construct(
        private readonly Kernel $kernel,
        private readonly Clock $clock,
        private readonly \Closure $hub,
        private readonly Authorization $ownSessionAuthorization,
        private readonly AuditWriter $ownSessionAudit,
        private readonly RecoveryPause $recoveryPause,
        private readonly ApprovedChanges $approvedChanges,
        private readonly SiloRegistry $silos,
        private readonly Placements $placements,
        private readonly SiloId $platformSiloId,
        private readonly string $environment,
        private readonly string $securityMode,
        private readonly array $config,
        private readonly \ArrayObject $booted,
    ) {
    }

    public function clock(): Clock
    {
        return $this->clock;
    }

    public function work(): SiloWork
    {
        return $this->kernel->work();
    }

    public function authorization(): Authorization
    {
        return $this->kernel->work();
    }

    public function ownSessionAuthorization(): Authorization
    {
        return $this->ownSessionAuthorization;
    }

    public function ownSessionAudit(): AuditWriter
    {
        return $this->ownSessionAudit;
    }

    public function hub(): \PDO
    {
        return ($this->hub)();
    }

    /** One per module, on the Hub's application connection (D52 A4). */
    public function hubWork(): HubWork
    {
        return $this->hubWork ??= new PgHubWork($this->hub, $this->clock);
    }

    public function persons(): PersonDirectory
    {
        return $this->persons ??= new PgPersonDirectory($this->hub, $this->kernel->resolver(), $this->kernel->authorizer(), $this->clock);
    }

    public function extension(string $name): ?Extension
    {
        return $this->booted[$name] ?? null;
    }

    public function freezes(): FreezeCheck
    {
        $security = $this->booted['security'] ?? null;

        return $security instanceof SecurityExtension ? $security->freezeCheck() : new class () implements FreezeCheck {
            public function blockingFreeze(SiloContext $context, FreezeScope $scope, string $targetRef): ?string
            {
                throw new SiloKitException(ErrorCode::FinancialEnforcementUnavailable, 'The security module is not installed; freezes cannot be checked.');
            }
        };
    }

    public function signals(): SecuritySignals
    {
        $security = $this->booted['security'] ?? null;

        return $security instanceof SecurityExtension ? $security->signals() : new AllowSignals();
    }

    public function recoveryPause(): RecoveryPause
    {
        return $this->recoveryPause;
    }

    public function approvedChanges(): ApprovedChanges
    {
        return $this->approvedChanges;
    }

    public function environment(): string
    {
        return $this->environment;
    }

    public function securityMode(): string
    {
        return $this->securityMode;
    }

    public function connectionFor(SiloId $siloId): string
    {
        $silo = $this->silos->find($siloId);
        $connection = $silo === null ? null : $this->placements->connectionFor($silo->placementRef);

        return $connection ?? throw new SiloKitException(ErrorCode::SiloAccessDenied, "No connection serves {$siloId->value}.");
    }

    public function platformSiloId(): SiloId
    {
        return $this->platformSiloId;
    }

    public function config(): array
    {
        return $this->config;
    }
}
