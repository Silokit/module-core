<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Contracts\Event\EventTransaction;

/** Receipt + effect committed together; an exception rolls both back (state staged, then applied). */
final class InMemoryEventTransaction implements EventTransaction
{
    /** @var array<string, true> "consumer|event_id" */
    public array $receipts = [];
    /** @var list<string> committed effects */
    public array $effects = [];

    public function run(string $consumer, string $eventId, callable $effect): bool
    {
        $key = "{$consumer}|{$eventId}";
        if (isset($this->receipts[$key])) {
            return false;
        }
        $staged = [];
        $effect(new class($staged) {
            public function __construct(private array &$staged)
            {
            }

            public function write(string $effect): void
            {
                $this->staged[] = $effect;
            }
        });
        // Only reached if the effect didn't throw: commit receipt and effect together.
        $this->receipts[$key] = true;
        array_push($this->effects, ...$staged);

        return true;
    }
}
