<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;

/** Hub port: PERSONA membership in a Silo (spec 3.3.1). */
interface MembershipDirectory
{
    /**
     * @param bool $live true = ask the Hub now (money and admin actions, F7); false = may use a
     *        result no older than the decorator's window
     * @return MembershipCheck|null null when the Hub knows no such PERSONA for this PERSON
     * @throws \Throwable when the Hub can't be reached; the resolver turns it into MEMBERSHIP_UNVERIFIABLE
     */
    public function check(Id $personId, Id $personaId, SiloId $siloId, bool $live): ?MembershipCheck;
}
