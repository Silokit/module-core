<?php

declare(strict_types=1);

namespace SiloKit\Core\Config;

use SiloKit\Contracts\Application\ApplicationRules;
use SiloKit\Contracts\Error\ContractViolation;

/**
 * The application's silokit.yaml (contracts module/silokit-config). Two rules beyond shape:
 * - real_money is always false here: live money is enabled only by a separate signed record (§21.2);
 * - Sniffer Dog runs as guard_dog in production; puppy is for development and staging only.
 */
final class AppConfig
{
    private const SEMVER = '/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/D';
    private const KEYS = ['contracts_version', 'application', 'real_money', 'security_mode', 'environment', 'modules'];

    /** @param array<string, string> $modules name => version */
    private function __construct(
        public readonly string $contractsVersion,
        public readonly string $applicationName,
        public readonly string $sourceDirectory,
        public readonly string $securityMode,
        public readonly string $environment,
        public readonly array $modules,
        /** D53: the application's id (`app:<id>`, prefix `<id>_`), and its Silo migrations directory, relative to the project. */
        public readonly ?string $applicationId = null,
        public readonly ?string $migrations = null,
    ) {
    }

    public static function fromYamlFile(string $path): self
    {
        if (!class_exists(\Symfony\Component\Yaml\Yaml::class)) {
            throw new \RuntimeException('Reading silokit.yaml needs symfony/yaml.');
        }
        $data = \Symfony\Component\Yaml\Yaml::parseFile($path);

        return self::fromArray(\is_array($data) ? $data : []);
    }

    /** @param array<string, mixed> $c @throws ContractViolation */
    public static function fromArray(array $c): self
    {
        $keys = array_keys($c);
        if (array_diff(self::KEYS, $keys) !== [] || array_diff($keys, self::KEYS) !== []) {
            throw ContractViolation::validation('silokit.yaml needs exactly: ' . implode(', ', self::KEYS) . '.');
        }
        if ($c['real_money'] !== false) {
            throw ContractViolation::validation('real_money cannot be enabled from silokit.yaml; live money needs a signed enablement record.');
        }
        if (!\in_array($c['environment'], ['development', 'staging', 'production'], true)
            || !\in_array($c['security_mode'], ['puppy', 'guard_dog'], true)) {
            throw ContractViolation::validation('environment or security_mode is invalid.');
        }
        if ($c['environment'] === 'production' && $c['security_mode'] !== 'guard_dog') {
            throw ContractViolation::validation('Production runs Sniffer Dog as guard_dog; puppy is for development and staging.');
        }
        $app = $c['application'];
        if (!\is_array($app) || array_diff(['name', 'source_directory'], array_keys($app)) !== []
            || array_diff(array_keys($app), ['name', 'id', 'source_directory', 'migrations']) !== []
            || !\is_string($app['name']) || $app['name'] === ''
            || !\is_string($app['source_directory']) || preg_match('#^src/#', $app['source_directory']) !== 1 || str_contains($app['source_directory'], '..')) {
            throw ContractViolation::validation('application needs a name and a source_directory under src/ (and optionally id and migrations).');
        }
        $id = $app['id'] ?? null;
        if ($id !== null && (!\is_string($id) || ApplicationRules::checkId($id) !== $id)) {
            throw ContractViolation::validation('application.id is invalid.');
        }
        $migrations = $app['migrations'] ?? null;
        if ($migrations !== null && (!\is_string($migrations) || preg_match('#^[A-Za-z0-9_./-]+$#D', $migrations) !== 1 || str_starts_with($migrations, '/')
            || preg_match('#(^|/)\.\.(/|$)#', $migrations) === 1)) {
            throw ContractViolation::validation('application.migrations is a directory inside the project (D53).');
        }
        if ($migrations !== null && $id === null) {
            throw ContractViolation::validation('application.migrations needs application.id (D53).');
        }
        if (!\is_string($c['contracts_version']) || preg_match(self::SEMVER, $c['contracts_version']) !== 1 || !\is_array($c['modules'])) {
            throw ContractViolation::validation('contracts_version must be semver and modules a list.');
        }
        $modules = [];
        foreach ($c['modules'] as $m) {
            if (!\is_array($m) || array_diff(array_keys($m), ['name', 'version']) !== [] || \count($m) !== 2
                || preg_match('/^[a-z][a-z0-9-]{1,63}$/D', (string) $m['name']) !== 1
                || preg_match(self::SEMVER, (string) $m['version']) !== 1 || isset($modules[$m['name']])) {
                throw ContractViolation::validation('Each module needs a unique name and a pinned semver version.');
            }
            $modules[$m['name']] = $m['version'];
        }

        return new self($c['contracts_version'], $app['name'], $app['source_directory'], $c['security_mode'], $c['environment'], $modules, $id, $migrations);
    }
}
