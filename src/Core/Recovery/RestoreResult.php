<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Time\Timestamp;

final class RestoreResult
{
    public function __construct(
        /** Time of the last committed transaction actually recovered (spec 12.2: RPO is measured from this). */
        public readonly Timestamp $recoveredTo,
        /** The restore tool confirms the old primary is fenced, so exactly one writable primary exists. */
        public readonly bool $singleWritablePrimary,
    ) {
    }
}
