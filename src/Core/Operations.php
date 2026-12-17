<?php

declare(strict_types=1);

namespace SiloKit\Core;

use SiloKit\Core\Config\AppConfig;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Audit\Checkpointer;
use SiloKit\Core\Audit\CheckpointStore;
use SiloKit\Core\Audit\CheckpointVerifier;
use SiloKit\Core\Audit\FileCheckpointStore;
use SiloKit\Core\Audit\FileSigningKeys;
use SiloKit\Core\Audit\SigningKeys;
use SiloKit\Core\Database\MaintenanceTransaction;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Contracts\Event\Consumer;
use SiloKit\Contracts\Event\EventTransaction;
use SiloKit\Core\Event\Dispatcher;
use SiloKit\Core\Event\OutboxRelay;
use SiloKit\Core\Event\SiloOutboxWorker;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Event\BrokerPublisher;
use SiloKit\Core\Lifecycle\FinancialPosition;
use SiloKit\Core\Lifecycle\SiloLifecycle;
use SiloKit\Core\Postgres\PgAuditLog;
use SiloKit\Core\Postgres\PgEventTransaction;
use SiloKit\Core\Postgres\PgHub;
use SiloKit\Core\Postgres\PgHubAuditLog;
use SiloKit\Core\Postgres\PgOutboxStore;
use SiloKit\Core\Postgres\PgRecoveryReports;
use SiloKit\Core\Postgres\PgRecoveryStorage;
use SiloKit\Core\Postgres\PgSiloAdministration;
use SiloKit\Core\Postgres\PgSiloStorage;
use SiloKit\Contracts\Recovery\FinancialRecovery;
use SiloKit\Core\Recovery\Restorer;
use SiloKit\Core\Recovery\SiloRestore;

/**
 * Operations wiring: migrations, Silo lifecycle, restore, audit checkpoints and the Hub outbox relay.
 * Separate from the request Kernel because it needs privileged maintenance connections, which
 * application servers should not hold. Configuration is validated at construction.
 *
 * Config: connections (name => dsn/username/password), hub_connection, hub_maintenance_connection,
 * maintenance (placement_ref => connection), signing (keys_dir, key_ref), checkpoints_dir.
 */
final class Operations
{
    private readonly PgConnections $connections;
    private readonly MaintenanceTransaction $maintenance;
    private readonly string $migrations;

    /** @param array<string, mixed> $config */
    public function __construct(
        private readonly array $config,
        private readonly Kernel $kernel,
        private readonly Clock $clock,
        private readonly ?SigningKeys $keys = null,
        private readonly ?CheckpointStore $checkpointStore = null,
    ) {
        $this->connections = new PgConnections($config['connections'] ?? []);
        foreach (['hub_connection', 'hub_maintenance_connection'] as $key) {
            if (!$this->connections->has((string) ($config[$key] ?? ''))) {
                throw new \InvalidArgumentException("{$key} must name a configured connection.");
            }
        }
        if ($config['hub_connection'] === $config['hub_maintenance_connection']) {
            throw new \InvalidArgumentException('The Hub maintenance connection must use a different role from the application.');
        }
        foreach ($config['maintenance'] ?? [] as $placement => $name) {
            if (!$this->connections->has($name) || $name === $config['hub_maintenance_connection']) {
                throw new \InvalidArgumentException("Maintenance connection for '{$placement}' must be a configured Silo connection.");
            }
        }
        $this->maintenance = new MaintenanceTransaction($this->connections, $config['maintenance'] ?? []);
        $this->migrations = \dirname(__DIR__, 2) . '/database/migrations';
    }

    /** @return list<string> migrations applied */
    public function migrateHub(): array
    {
        return (new Migrator())->migrate($this->hubMaintenance(), "{$this->migrations}/hub");
    }

    /** @return list<string> migrations applied */
    public function migrateSilo(string $placementRef): array
    {
        return (new Migrator())->migrate($this->maintenance->connectionFor($placementRef), "{$this->migrations}/silo");
    }

    /**
     * A module's Silo migrations, in its own namespace, after Core's. Every table they create with a
     * silo_id column must be protected with silokit_protect_table(), or the migration is rolled back.
     *
     * @return list<string> migrations applied
     */
    public function migrateSiloModule(string $placementRef, string $module, string $directory): array
    {
        return (new Migrator())->migrate($this->maintenance->connectionFor($placementRef), $directory, "module:{$module}");
    }

    /**
     * The application's own Silo migrations (D53; rules application.*), in namespace `app:<id>`, after Core's
     * and the modules'. `$config` is the application's silokit.yaml; `$projectDir` the directory its
     * `application.migrations` is relative to. Add-only, prefixed `<id>_`, nothing outside the prefix, and every
     * table with silo_id and Core's isolation, or the migration is rolled back. Never on the Hub.
     *
     * @return list<string> migrations applied
     */
    public function migrateApplication(string $placementRef, AppConfig $config, string $projectDir): array
    {
        if ($config->applicationId === null || $config->migrations === null) {
            throw new \InvalidArgumentException('silokit.yaml names no application.id and application.migrations.');
        }

        return (new Migrator())->migrate($this->maintenance->connectionFor($placementRef), rtrim($projectDir, '/') . '/' . $config->migrations,
            "app:{$config->applicationId}");
    }

    /**
     * A module's Hub migrations, in its own namespace, after Core's (D52 A4: module-auth). The same
     * add-only rules as every migration.
     *
     * @return list<string> migrations applied
     */
    public function migrateHubModule(string $module, string $directory): array
    {
        return (new Migrator())->migrate($this->hubMaintenance(), $directory, "module:{$module}");
    }

    public function lifecycle(?FinancialPosition $finances = null, ?\SiloKit\Core\Identity\PersonErasures $erasures = null): SiloLifecycle
    {
        $hub = $this->hubMaintenance();

        return new SiloLifecycle(new PgSiloAdministration($hub, $this->clock), (new PgHub($hub))->silos(),
            new PgSiloStorage($this->maintenance, "{$this->migrations}/silo"), $this->kernel->authorizer(), $this->kernel->modules(),
            $this->clock, $finances, $erasures);
    }

    public function restore(Restorer $restorer, ?FinancialRecovery $finances = null, bool $liveMoney = false,
        ?\SiloKit\Core\Identity\PersonErasures $erasures = null): SiloRestore
    {
        $hub = $this->hubMaintenance();

        return new SiloRestore($this->lifecycle(null, $erasures), (new PgHub($hub))->silos(), new PgSiloAdministration($hub, $this->clock), $restorer,
            new PgRecoveryStorage($this->maintenance), $this->checkpointStore(), new CheckpointVerifier($this->signingKeys()),
            new PgRecoveryReports($hub), $this->clock, $liveMoney, $finances);
    }

    /** @return array<string, mixed>|null the signed checkpoint, or null for an empty stream */
    public function checkpointSilo(SiloId $siloId): ?array
    {
        $record = (new PgHub($this->hubMaintenance()))->silos()->find($siloId) ?? throw new \RuntimeException("Unknown Silo {$siloId}.");

        return $this->maintenance->run($record->placementRef, $siloId,
            fn (\PDO $pdo): ?array => $this->checkpointer()->checkpoint(Scope::silo($siloId), new PgAuditLog($pdo)));
    }

    /** @return array<string, mixed>|null */
    public function checkpointHub(): ?array
    {
        return $this->checkpointer()->checkpoint(Scope::hub(), new PgHubAuditLog($this->hubMaintenance()));
    }

    public function hubRelay(BrokerPublisher $publisher): OutboxRelay
    {
        return new OutboxRelay(PgOutboxStore::hub($this->connections->get($this->config['hub_connection'])), $publisher);
    }

    /**
     * In-process delivery of Hub events to every installed module extension that is a Consumer.
     *
     * @param iterable<Consumer>|null $consumers defaults to the registry's consumer extensions
     */
    public function hubDispatcher(?iterable $consumers = null): Dispatcher
    {
        $hub = $this->connections->get($this->config['hub_connection']);
        $consumers ??= $this->consumers();

        return new Dispatcher($consumers, static fn (array $envelope): EventTransaction => PgEventTransaction::hub($hub));
    }

    /** Relays Silo outboxes, each as that Silo's configured worker principal (config outbox_workers). */
    public function siloOutboxWorker(): SiloOutboxWorker
    {
        $tx = $this->kernel->transactions();

        return new SiloOutboxWorker($this->kernel->resolver(), $this->kernel->authorizer(), $this->config['outbox_workers'] ?? [],
            static fn (SiloContext $c): \SiloKit\Core\Event\OutboxStore => PgOutboxStore::silo($tx, $c),
            static fn (SiloContext $c): EventTransaction => PgEventTransaction::silo($tx, $c));
    }

    /** @return list<Consumer> installed module extensions that consume events */
    public function consumers(): array
    {
        $consumers = [];
        foreach ($this->kernel->modules()->installed() as $name) {
            try {
                $extension = $this->kernel->modules()->extension($name);
            } catch (\SiloKit\Contracts\Module\ModuleNotInstalled) {
                continue; // installed without an extension object
            }
            if ($extension instanceof Consumer) {
                $consumers[] = $extension;
            }
        }

        return $consumers;
    }

    public function signingKeys(): SigningKeys
    {
        return $this->keys ?? new FileSigningKeys((string) ($this->config['signing']['keys_dir'] ?? throw new \InvalidArgumentException('signing.keys_dir is not configured.')));
    }

    private function checkpointer(): Checkpointer
    {
        return new Checkpointer($this->signingKeys(), $this->checkpointStore(), $this->clock,
            (string) ($this->config['signing']['key_ref'] ?? throw new \InvalidArgumentException('signing.key_ref is not configured.')));
    }

    private function checkpointStore(): CheckpointStore
    {
        return $this->checkpointStore ?? new FileCheckpointStore((string) ($this->config['checkpoints_dir'] ?? throw new \InvalidArgumentException('checkpoints_dir is not configured.')));
    }

    private function hubMaintenance(): \PDO
    {
        return $this->connections->get($this->config['hub_maintenance_connection']);
    }
}
