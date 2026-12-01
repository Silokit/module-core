<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;

/** Hub answer for (PERSON, PERSONA, Silo). Roles come from the Hub, never from the request. */
final class MembershipCheck
{
    /** @param list<string> $roles */
    public function __construct(
        public readonly Id $personId,
        public readonly Id $personaId,
        public readonly SiloId $siloId,
        public readonly MembershipResult $result,
        public readonly array $roles,
        public readonly \DateTimeImmutable $verifiedAt,
    ) {
    }
}
