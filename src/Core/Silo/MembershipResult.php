<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

/** Contracts `persona/membership-check` result. Only Member permits continuing. */
enum MembershipResult: string
{
    case Member = 'member';
    case NotMember = 'not_member';
    case Suspended = 'suspended';
    case Unverifiable = 'unverifiable';
}
