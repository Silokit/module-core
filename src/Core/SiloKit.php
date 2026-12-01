<?php

declare(strict_types=1);

namespace SiloKit\Core;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Module\ModuleNotInstalled;
use SiloKit\Contracts\Module\ModuleRegistry;

/**
 * The one import an application needs (spec 5.1):
 *
 *     use SiloKit\Core\SiloKit;
 *     $kit = new SiloKit(siloId: 'SILO-MY-FAKA-ZA', modules: $registry);
 *     $kit->extension('domain');   // canonical
 *     $kit->domain;                // alias of the line above (D6)
 *
 * `siloId` is only the Silo this application *requests*. Nothing here grants access: every business
 * operation resolves a verified SiloContext through the SiloResolver first (spec 3.3).
 */
final class SiloKit
{
    public readonly SiloId $requestedSiloId;

    public function __construct(string $siloId, private readonly ModuleRegistry $modules)
    {
        $this->requestedSiloId = SiloId::of($siloId);
    }

    public function modules(): ModuleRegistry
    {
        return $this->modules;
    }

    /** @throws ModuleNotInstalled */
    public function extension(string $name): Extension
    {
        return $this->modules->extension($name);
    }

    /** v12 compatibility alias: `$kit->domain` ≡ `$kit->extension('domain')`. Never auto-installs. */
    public function __get(string $name): Extension
    {
        return $this->extension($name);
    }

    public function __isset(string $name): bool
    {
        return $this->modules->has($name);
    }

    /** The facade is read-only. */
    public function __set(string $name, mixed $value): never
    {
        throw new \LogicException('The SiloKit facade is read-only.');
    }
}
