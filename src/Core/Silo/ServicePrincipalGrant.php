<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Identifier\SiloId;

/** Hub record for a service principal (contracts `policy/service-principal`). No wildcard Silo scope. */
final class ServicePrincipalGrant
{
    /** @param list<string> $permittedActions */
    public function __construct(
        public readonly string $status,
        /** The single Silo it may act in; null means Hub scope only. */
        public readonly ?SiloId $siloScope,
        public readonly array $permittedActions,
        public readonly ?\DateTimeImmutable $expiresAt,
    ) {
    }
}
