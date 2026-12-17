<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

use SiloKit\Contracts\Error\ContractViolation;

/** Contracts `schemas/module/manifest`: the fields the registry needs to check compatibility. */
final class ModuleManifest
{
    private const NAME = '/^[a-z][a-z0-9-]{1,63}$/D';
    private const SEMVER = '/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/D';
    private const REQUIRED = ['name', 'version', 'class', 'contracts_version', 'core_constraint', 'dependencies',
        'capabilities', 'permissions', 'events', 'owner', 'isolation'];

    /** @param array<string, string> $dependencies name => version constraint */
    private function __construct(
        public readonly string $name,
        public readonly string $version,
        public readonly ModuleClass $class,
        public readonly string $contractsConstraint,
        public readonly string $coreConstraint,
        public readonly array $dependencies,
        public readonly string $isolation,
        /** D68: the module keeps personal data and must register a PersonEraser. */
        public readonly bool $personalData = false,
    ) {
    }

    /** @param array<string, mixed> $m */
    public static function fromContract(array $m): self
    {
        $keys = array_keys($m);
        if (array_diff(self::REQUIRED, $keys) !== [] || array_diff($keys, [...self::REQUIRED, 'personal_data']) !== []) {
            throw ContractViolation::validation('Module manifest has missing or unexpected fields.');
        }
        if (!\is_string($m['name']) || preg_match(self::NAME, $m['name']) !== 1
            || !\is_string($m['version']) || preg_match(self::SEMVER, $m['version']) !== 1) {
            throw ContractViolation::validation('Module manifest needs a valid name and semver version.');
        }
        $class = ModuleClass::tryFrom((string) $m['class']);
        if ($class === null || !\in_array($m['isolation'], ['in_process_trusted', 'separate_process'], true)
            || !\is_array($m['capabilities']) || $m['capabilities'] === []) {
            throw ContractViolation::validation('Module manifest has an invalid class, isolation or capabilities.');
        }
        $dependencies = [];
        foreach ((array) $m['dependencies'] as $dep) {
            if (!\is_array($dep) || !\is_string($dep['name'] ?? null) || preg_match(self::NAME, $dep['name']) !== 1
                || !\is_string($dep['constraint'] ?? null) || $dep['constraint'] === '') {
                throw ContractViolation::validation('Module dependency is malformed.');
            }
            $dependencies[$dep['name']] = $dep['constraint'];
        }

        if (\array_key_exists('personal_data', $m) && !\is_bool($m['personal_data'])) {
            throw ContractViolation::validation('Module manifest personal_data is a boolean.');
        }

        return new self($m['name'], $m['version'], $class, (string) $m['contracts_version'],
            (string) $m['core_constraint'], $dependencies, $m['isolation'], (bool) ($m['personal_data'] ?? false));
    }
}
