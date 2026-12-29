<?php

declare(strict_types=1);

namespace SiloKit\Core\Boot;

use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Module\Provider;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\SecurityExtension;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Change\SensitiveChanges;
use SiloKit\Core\Config\AppConfig;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Kernel;
use SiloKit\Core\Module\ModuleManifest;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Postgres\PgAuditWriter;
use SiloKit\Core\Postgres\PgHub;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Core\Identity\PersonErasures;
use SiloKit\Core\Postgres\PgAppendOnlyExpiry;
use SiloKit\Core\Postgres\PgHubWork;
use SiloKit\Core\Postgres\PgPersonDirectory;
use SiloKit\Core\Postgres\PgPolicyInstallations;
use SiloKit\Core\Postgres\PgPolicyStore;
use SiloKit\Core\Postgres\PgRecoveryReports;
use SiloKit\Core\Recovery\ReportRecoveryPause;
use SiloKit\Core\Silo\Placements;

/**
 * Boots an application from its project directory (v12.1.1 §14 service provider; D36):
 *
 *     $app = Boot::application(__DIR__, require __DIR__ . '/config/runtime.php', $clock);
 *     $kit = $app->facade('SILO-MY-SHOP');
 *     $kit->extension('ecommerce');
 *
 * Reads silokit.yaml, finds the modules it names among the Composer-installed packages that declare
 * `extra.silokit.provider`, checks each module's manifest version against the pin, and boots them in
 * dependency order. Nothing is guessed: a module that isn't installed, is another version, or whose
 * provider disagrees with its manifest stops the boot (MODULE_INCOMPATIBLE).
 *
 * Runtime configuration (from the environment or a vault, never silokit.yaml):
 *   database: Kernel::postgres configuration (connections, hub_connection, placements)
 *   platform_silo: the platform-owned Silo
 *   modules: per-module configuration, e.g. ['security' => ['sniffer_principal_id' => 'spn_…']]
 */
final class Boot
{
    /** @param array{database: array<string, mixed>, platform_silo: string, modules?: array<string, array<string, mixed>>} $runtime */
    public static function application(string $projectDir, array $runtime, Clock $clock): Application
    {
        $config = AppConfig::fromYamlFile($projectDir . '/silokit.yaml');
        $providers = self::providers($projectDir, $config);
        $signals = new class () implements SecuritySignals {
            public ?SecuritySignals $target = null;

            public function observe(string $type, ?SiloId $siloId, array $attributes, ?Money $amount = null): SignalDecision
            {
                return $this->target?->observe($type, $siloId, $attributes, $amount) ?? SignalDecision::Allow;
            }
        };
        $platform = SiloId::of((string) ($runtime['platform_silo'] ?? ''));

        $contextIn = null;
        $kernel = Kernel::postgres($runtime['database'], static function (Kernel $kernel, PgConnections $connections, string $hubName, Placements $placements, PgHub $hub)
            use ($runtime, $config, $providers, $signals, $platform, $clock, &$contextIn): Registry {
            // D68: Core's erasure context in another Silo: the caller's principal and ids, that Silo's connection.
            $contextIn = static function (SiloContext $from, SiloId $to) use ($hub, $placements): SiloContext {
                $silo = $hub->silos()->find($to);
                $connection = $silo === null ? null : $placements->connectionFor($silo->placementRef);
                if ($connection === null) {
                    throw new SiloKitException(ErrorCode::SiloAccessDenied, "No connection serves {$to->value}.");
                }

                return new SiloContext($to, $from->principal, $from->requestId, $from->correlationId, $from->security, [], $connection, $from->membershipVerifiedAt, $from->delegation);
            };
            $hubPdo = static fn (): \PDO => $connections->get($hubName);
            // Own sessions: a separate pool, so Sniffer Dog's writes never wait on an application transaction.
            $ownTx = new SiloTransaction(new PgConnections($runtime['database']['connections']));
            $ownAudit = new PgAuditWriter($ownTx, $clock);
            $ownAuthorization = new Authorizer(new StoredPolicy(new PgPolicyStore($ownTx)), $ownAudit);
            $recovery = new ReportRecoveryPause(new PgRecoveryReports($hubPdo()));
            $changes = new SensitiveChanges($hubPdo, $kernel->authorizer(), $kernel->audit(), $clock);
            /** @var \ArrayObject<string, Extension> $booted */
            $booted = new \ArrayObject();
            $entries = [];
            foreach ($providers as $name => [$class, $manifest]) {
                $services = new ModuleServices($kernel, $clock, $hubPdo, $ownAuthorization, $ownAudit, $recovery, $changes, $hub->silos(), $placements, $platform,
                    $config->environment, $config->securityMode, $runtime['modules'][$name] ?? [], $booted);
                $extension = $class::boot($services);
                if ($extension::name() !== $name) {
                    throw self::incompatible("The '{$name}' provider booted an extension named '{$extension::name()}'.");
                }
                $booted[$name] = $extension;
                if ($extension instanceof SecurityExtension) {
                    $signals->target = $extension->signals();
                }
                $entries[] = ['manifest' => $manifest, 'extension' => $extension];
            }

            return new Registry($entries, Kernel::VERSION, Kernel::CONTRACTS_VERSION, false, $config->environment === 'production' ? ['security'] : []);
        }, $clock, $signals);

        $hubName = $runtime['database']['hub_connection'];
        $hubConnections = new PgConnections($runtime['database']['connections']);

        $hubPdo = static fn (): \PDO => $hubConnections->get($hubName);
        $changes = new SensitiveChanges($hubPdo, $kernel->authorizer(), $kernel->audit(), $clock);

        $erasures = new PersonErasures($kernel->modules(), $contextIn, $kernel->work(), new PgHubWork($hubPdo, $clock), $clock, $signals);

        return new Application($kernel, $config, $changes, new PgPersonDirectory($hubPdo, $kernel->resolver(), $kernel->authorizer(), $clock, $erasures),
            new PgPolicyInstallations($kernel->transactions(), $changes, $kernel->authorizer()), $erasures,
            new PgAppendOnlyExpiry($kernel->work(), $kernel->work(), $hubPdo));
    }

    /**
     * The providers for silokit.yaml's modules, in boot order.
     *
     * @return array<string, array{0: class-string<Provider>, 1: ModuleManifest}>
     */
    private static function providers(string $projectDir, AppConfig $config): array
    {
        $installedFile = $projectDir . '/vendor/composer/installed.json';
        $installed = is_file($installedFile) ? json_decode((string) file_get_contents($installedFile), true, 64, JSON_THROW_ON_ERROR) : [];
        $found = [];
        foreach ($installed['packages'] ?? $installed as $package) {
            $class = $package['extra']['silokit']['provider'] ?? null;
            if (!\is_string($class)) {
                continue;
            }
            $dir = \dirname($installedFile) . '/' . ($package['install-path'] ?? '');
            $manifestFile = $dir . '/silokit-module.json';
            if (!is_file($manifestFile)) {
                throw self::incompatible("{$package['name']} declares a provider but has no silokit-module.json.");
            }
            $manifest = ModuleManifest::fromContract(json_decode((string) file_get_contents($manifestFile), true, 64, JSON_THROW_ON_ERROR));
            if (!class_exists($class) || !is_subclass_of($class, Provider::class) || $class::name() !== $manifest->name) {
                throw self::incompatible("{$package['name']}: provider {$class} is not a SiloKit provider for '{$manifest->name}'.");
            }
            $found[$manifest->name] = [$class, $manifest];
        }

        $wanted = [];
        foreach ($config->modules as $name => $version) {
            $entry = $found[$name] ?? throw self::incompatible("silokit.yaml names '{$name}', which is not installed (composer require it).");
            if ($entry[1]->version !== $version) {
                throw self::incompatible("silokit.yaml pins {$name} {$version}, but {$entry[1]->version} is installed.");
            }
            $wanted[$name] = $entry;
        }

        // Dependency order: a module boots after the installed modules it names in after().
        $ordered = [];
        $visit = static function (string $name, array $path) use (&$visit, &$ordered, $wanted): void {
            if (isset($ordered[$name])) {
                return;
            }
            if (\in_array($name, $path, true)) {
                throw self::incompatible('Module boot order has a cycle: ' . implode(' -> ', [...$path, $name]) . '.');
            }
            foreach ($wanted[$name][0]::after() as $before) {
                if (isset($wanted[$before])) {
                    $visit($before, [...$path, $name]);
                }
            }
            $ordered[$name] = $wanted[$name];
        };
        foreach (array_keys($wanted) as $name) {
            $visit($name, []);
        }

        return $ordered;
    }

    private static function incompatible(string $message): SiloKitException
    {
        return new SiloKitException(ErrorCode::ModuleIncompatible, $message);
    }
}
