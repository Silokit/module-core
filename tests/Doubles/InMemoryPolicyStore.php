<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyStore;

final class InMemoryPolicyStore implements PolicyStore
{
    /** @var array<string, PolicyDocument> */
    public array $active = [];

    public function activeFor(SiloContext $context): ?PolicyDocument
    {
        return $this->active[$context->siloId->value] ?? null;
    }
}
