<?php

declare(strict_types=1);

namespace SiloKit\Core\Silo;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Time\Clock;

/**
 * F7 revocation window: reuses a Hub answer for at most 60 seconds, and never for live checks.
 * Only "member" answers are cached, so a revocation or suspension is seen on the next lookup.
 */
final class CachedMembershipDirectory implements MembershipDirectory
{
    public const MAX_AGE_SECONDS = 60;

    /** @var array<string, MembershipCheck> */
    private array $cache = [];

    public function __construct(private readonly MembershipDirectory $hub, private readonly Clock $clock)
    {
    }

    public function check(Id $personId, Id $personaId, SiloId $siloId, bool $live): ?MembershipCheck
    {
        $key = "{$personId}|{$personaId}|{$siloId}";
        $cached = $this->cache[$key] ?? null;
        if (!$live && $cached !== null) {
            $age = $this->clock->now()->value->getTimestamp() - $cached->verifiedAt->getTimestamp();
            if ($age >= 0 && $age <= self::MAX_AGE_SECONDS) {
                return $cached;
            }
        }
        unset($this->cache[$key]);

        $fresh = $this->hub->check($personId, $personaId, $siloId, true);
        if ($fresh !== null && $fresh->result === MembershipResult::Member) {
            $this->cache[$key] = $fresh;
        }

        return $fresh;
    }
}
