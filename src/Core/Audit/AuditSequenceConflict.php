<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

/** Another writer took this sequence number. The recorder re-reads the head and retries. */
final class AuditSequenceConflict extends \RuntimeException
{
}
