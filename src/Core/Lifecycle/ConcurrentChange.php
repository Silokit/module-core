<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

/** The Silo's status changed between reading and applying; nothing was written. */
final class ConcurrentChange extends \RuntimeException
{
}
