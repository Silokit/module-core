<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\SiloId;

/** Contracts `silo/deletion-tombstone`. Kept in the Hub, outside the data it deletes. */
final class Tombstone
{
    public function __construct(
        public readonly Id $tombstoneId,
        public readonly SiloId $siloId,
        public readonly string $subjectType,   // silo | person_data | record_set
        public readonly string $subjectRef,
        public readonly string $instruction,   // erase | de_identify | retain_restricted
        public readonly string $retentionPlanRef,
        public readonly \DateTimeImmutable $recordedAt,
        public readonly ?\DateTimeImmutable $appliedAt,
        public readonly string $auditId,
    ) {
    }
}
