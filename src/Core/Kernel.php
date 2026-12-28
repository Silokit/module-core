<?php

declare(strict_types=1);

namespace SiloKit\Core;

use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Context\SiloResolver;
use SiloKit\Contracts\Policy\PolicyDecision;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Module\Registry;
use SiloKit\Contracts\Policy\Disclosure;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\CoreDisclosure;
use SiloKit\Core\Policy\PolicyStore;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Postgres\PgAuditWriter;
use SiloKit\Core\Postgres\PgHub;
use SiloKit\Core\Postgres\PgPolicyStore;
use SiloKit\Core\Silo\CachedMembershipDirectory;
use SiloKit\Core\Silo\Placements;
use SiloKit\Core\Silo\Resolver;

/**
 * Core wiring. The order every request follows (spec 3.3):
 *   $context = $kernel->context($authenticatedRequest, live: $isMoneyOrAdmin);   // steps 1–5
 *   $kernel->authorize($context, 'CONFIRM', 'order', $id, $attributes);          // step 6
 *   ...business work in $kernel->transactions()->run($context, ...)              // step 7
 */
final class Kernel
{
    public const VERSION = '0.1.0';
    /** silokit/contracts version this Core conforms to (contracts.lock.json). */
    public const CONTRACTS_VERSION = '0.2.0';

    private readonly Authorizer $authorizer;
    private ?PgSiloWork $work = null;

    public function __construct(
        private readonly SiloResolver $resolver,
        PolicyStore $policies,
        private readonly AuditWriter $audit,
        private readonly Registry $modules,
        private readonly ?SiloTransaction $transactions = null,
        private readonly ?SecuritySignals $signals = null,
        private readonly ?Clock $clock = null,
    ) {
        $this->authorizer = new Authorizer(new StoredPolicy($policies), $audit, $signals);
    }

    /**
     * PostgreSQL wiring from configuration. Credentials come from configuration (environment or
     * vault), never from the Silo registry.
     *
     * @param array{connections: array<string, array{dsn: string, username: string, password: string}>,
     *              hub_connection: string, placements: array<string, string>} $config
     * $modules is a ready Registry, or a closure that builds one once Core is wired (Boot, D36): it gets
     * a provisional kernel sharing this kernel's connections, Hub, resolver, Policy and audit, plus the
     * connections, the Hub connection name and the placements.
     *
     * @param Registry|\Closure(self, PgConnections, string, Placements, PgHub): Registry $modules
     * @throws \InvalidArgumentException on inconsistent configuration (fails at boot, not mid-request)
     */
    public static function postgres(array $config, Registry|\Closure $modules, Clock $clock, ?SecuritySignals $signals = null): self
    {
        $connections = new PgConnections($config['connections'] ?? []);
        $hubName = $config['hub_connection'] ?? '';
        if (!$connections->has($hubName)) {
            throw new \InvalidArgumentException("hub_connection '{$hubName}' is not a configured connection.");
        }
        $placementMap = $config['placements'] ?? [];
        foreach ($placementMap as $ref => $name) {
            if ($name === $hubName || !$connections->has($name)) {
                throw new \InvalidArgumentException("Placement '{$ref}' must map to a configured Silo connection, never the Hub.");
            }
        }

        $hub = new PgHub(static fn (): \PDO => $connections->get($hubName)); // connects on first use
        $tx = new SiloTransaction($connections);
        $placements = new class($placementMap) implements Placements {
            /** @param array<string, string> $map */
            public function __construct(private readonly array $map)
            {
            }

            public function connectionFor(string $placementRef): ?string
            {
                return $this->map[$placementRef] ?? null;
            }
        };

        $resolver = new Resolver(new CachedMembershipDirectory($hub->memberships(), $clock), $hub->servicePrincipals(), $hub->silos(), $placements, $clock, $signals);
        $policies = new PgPolicyStore($tx);
        $audit = new PgAuditWriter($tx, $clock);
        if ($modules instanceof \Closure) {
            $provisional = new self($resolver, $policies, $audit, new Registry([], self::VERSION, self::CONTRACTS_VERSION), $tx, $signals, $clock);
            $modules = $modules($provisional, $connections, $hubName, $placements, $hub);
        }

        $kernel = new self($resolver, $policies, $audit, $modules, $tx, $signals, $clock);
        if (isset($provisional)) {
            $kernel->work = $provisional->work(); // modules hold this unit of work; the application must run the same one
        }

        return $kernel;
    }

    /** Steps 1–5. Pass live: true for money and administrative actions (F7). */
    public function context(AuthenticatedRequest $request, bool $live = false): SiloContext
    {
        return $this->resolver->resolve($request, $live);
    }

    /**
     * Step 6. Denials are audited and throw POLICY_DENIED; sensitive allows are audited or refused.
     *
     * @param array<string, scalar|null> $attributes
     */
    public function authorize(SiloContext $context, string $action, string $resourceType, ?string $resourceId = null, array $attributes = [], bool $sensitive = false): PolicyDecision
    {
        return $this->authorizer->authorize(new PolicyRequest($context, $action, $resourceType, $resourceId, $attributes), $sensitive);
    }

    public function resolver(): SiloResolver
    {
        return $this->resolver;
    }

    /** Audit in the context's Silo stream, each record in its own transaction. */
    public function audit(): AuditWriter
    {
        return $this->audit;
    }

    public function authorizer(): Authorizer
    {
        return $this->authorizer;
    }

    /** Reads through Policy's field rules (D71, rule policy.field-disclosure). */
    public function disclosure(): Disclosure
    {
        return new CoreDisclosure($this->authorizer, $this->audit);
    }

    public function modules(): Registry
    {
        return $this->modules;
    }

    /**
     * Atomic module work (contracts SiloWork). Its authorization() is transaction-aware: modules pass it
     * as their Authorization, so Policy and allowed sensitive decisions use the work's own transaction,
     * and denials are audited right after it ends, even when it rolls back.
     *
     * One instance per kernel: Authorization is transaction-aware only for the instance whose run() is
     * open, so modules and the application must share it.
     */
    public function work(): PgSiloWork
    {
        return $this->work ??= new PgSiloWork($this->transactions(), $this->clock ?? throw new \LogicException('This kernel has no clock configured.'), 3,
            $this->authorizer, $this->audit, $this->signals);
    }

    public function transactions(): SiloTransaction
    {
        return $this->transactions ?? throw new \LogicException('This kernel has no database transactions configured.');
    }

    /** The application facade for the Silo this app requests. */
    public function facade(string $siloId): SiloKit
    {
        return new SiloKit($siloId, $this->modules);
    }
}
