<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

use Composer\Semver\Semver;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Module\ModuleNotInstalled;
use SiloKit\Contracts\Module\ModuleRegistry;

/**
 * Module Registry (spec 5.2). Validates the whole installed set before boot: Core and contracts
 * constraints, dependency presence and versions, no cycles, mandatory modules present. Any problem
 * is MODULE_INCOMPATIBLE, and nothing boots. Trust checks (signature, provenance, scan) belong to
 * the installation lifecycle, not here.
 */
final class Registry implements ModuleRegistry
{
    /** @var array<string, array{manifest: ModuleManifest, extension: ?Extension}> */
    private array $modules = [];

    /**
     * @param list<array{manifest: ModuleManifest, extension?: ?Extension}> $installed
     * @param bool $moneyEnabled when true, mandatory_when_money_enabled modules must be present
     * @param list<string> $mandatory names the deployment requires (e.g. ["security"])
     * @throws SiloKitException MODULE_INCOMPATIBLE
     */
    public function __construct(
        array $installed,
        private readonly string $coreVersion,
        private readonly string $contractsVersion,
        bool $moneyEnabled = false,
        array $mandatory = [],
    ) {
        foreach ($installed as $entry) {
            $name = $entry['manifest']->name;
            if (isset($this->modules[$name])) {
                throw self::incompatible("Module '{$name}' is installed twice.");
            }
            $extension = $entry['extension'] ?? null;
            if ($extension !== null && $extension::name() !== $name) {
                throw self::incompatible("Extension for '{$name}' reports the name '{$extension::name()}'.");
            }
            $this->modules[$name] = ['manifest' => $entry['manifest'], 'extension' => $extension];
        }

        $this->checkConstraints();
        $this->checkCycles();
        $this->checkMandatory($moneyEnabled, $mandatory);
    }

    public function has(string $name): bool
    {
        return isset($this->modules[$name]);
    }

    public function extension(string $name): Extension
    {
        return $this->modules[$name]['extension'] ?? throw ModuleNotInstalled::named($name);
    }

    public function installed(): array
    {
        return array_keys($this->modules);
    }

    /** @return list<array{manifest: ModuleManifest, extension: ?Extension}> the installed set, for re-checking with a candidate */
    public function entries(): array
    {
        return array_values($this->modules);
    }

    public function manifest(string $name): ModuleManifest
    {
        return $this->modules[$name]['manifest'] ?? throw ModuleNotInstalled::named($name);
    }

    private function checkConstraints(): void
    {
        foreach ($this->modules as $name => ['manifest' => $m]) {
            if (!self::satisfies($this->coreVersion, $m->coreConstraint)) {
                throw self::incompatible("'{$name}' requires Core {$m->coreConstraint}; Core is {$this->coreVersion}.");
            }
            if (!self::satisfies($this->contractsVersion, $m->contractsConstraint)) {
                throw self::incompatible("'{$name}' requires contracts {$m->contractsConstraint}; contracts are {$this->contractsVersion}.");
            }
            foreach ($m->dependencies as $dep => $constraint) {
                if (!isset($this->modules[$dep])) {
                    throw self::incompatible("'{$name}' requires module '{$dep}', which is not installed.");
                }
                $version = $this->modules[$dep]['manifest']->version;
                if (!self::satisfies($version, $constraint)) {
                    throw self::incompatible("'{$name}' requires '{$dep}' {$constraint}; installed is {$version}.");
                }
            }
        }
    }

    private function checkCycles(): void
    {
        $state = [];
        $visit = function (string $name, array $path) use (&$visit, &$state): void {
            if (($state[$name] ?? null) === 'done') {
                return;
            }
            if (($state[$name] ?? null) === 'visiting') {
                throw self::incompatible('Module dependency cycle: ' . implode(' -> ', [...$path, $name]) . '.');
            }
            $state[$name] = 'visiting';
            foreach (array_keys($this->modules[$name]['manifest']->dependencies) as $dep) {
                $visit($dep, [...$path, $name]);
            }
            $state[$name] = 'done';
        };
        foreach (array_keys($this->modules) as $name) {
            $visit($name, []);
        }
    }

    /** @param list<string> $mandatory */
    private function checkMandatory(bool $moneyEnabled, array $mandatory): void
    {
        foreach ($mandatory as $name) {
            if (!isset($this->modules[$name])) {
                throw self::incompatible("Mandatory module '{$name}' is not installed.");
            }
        }
        if ($moneyEnabled) {
            $money = array_filter($this->modules, static fn (array $e): bool => $e['manifest']->class === ModuleClass::MandatoryWhenMoneyEnabled);
            if ($money === []) {
                throw new SiloKitException(ErrorCode::FinancialEnforcementUnavailable, 'Money is enabled but no financial enforcement module is installed.');
            }
        }
    }

    private static function satisfies(string $version, string $constraint): bool
    {
        try {
            return Semver::satisfies($version, $constraint);
        } catch (\UnexpectedValueException) {
            return false;
        }
    }

    private static function incompatible(string $message): SiloKitException
    {
        return new SiloKitException(ErrorCode::ModuleIncompatible, $message);
    }
}
