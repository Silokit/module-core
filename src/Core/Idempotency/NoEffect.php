<?php

declare(strict_types=1);

namespace SiloKit\Core\Idempotency;

/**
 * Throw this (wrapping the real cause) only when the operation provably changed nothing: nothing
 * committed, no provider call was made. The key is then closed as failed_final and the same request
 * gets the same failure. Any other exception leaves the outcome unknown and the key needs
 * reconciliation; it is never re-executed automatically.
 */
final class NoEffect extends \RuntimeException
{
    public static function because(\Throwable $cause): self
    {
        return new self($cause->getMessage(), 0, $cause);
    }
}
