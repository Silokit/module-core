<?php

declare(strict_types=1);

namespace SiloKit\Core\Lifecycle;

use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Lifecycle\Transition;

/**
 * Enforces every guard a contract transition names. A guard with no check supplied is a failure,
 * so a transition can't pass because someone forgot a guard.
 */
final class Guards
{
    /**
     * @param array<string, bool|callable(): bool> $checks guard name => result or lazy check
     * @throws ContractViolation INVALID_TRANSITION naming the failed or unchecked guard
     */
    public static function enforce(Transition $transition, array $checks): void
    {
        foreach ($transition->guards as $guard) {
            if (!\array_key_exists($guard, $checks)) {
                throw new ContractViolation(ErrorCode::InvalidTransition, "Guard '{$guard}' was not checked.");
            }
            $passed = \is_callable($checks[$guard]) ? ($checks[$guard])() : $checks[$guard];
            if ($passed !== true) {
                throw new ContractViolation(ErrorCode::InvalidTransition, "Guard '{$guard}' failed.");
            }
        }
    }
}
