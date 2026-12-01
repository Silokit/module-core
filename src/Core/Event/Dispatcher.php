<?php

declare(strict_types=1);

namespace SiloKit\Core\Event;

use SiloKit\Contracts\Event\Consumer;
use SiloKit\Contracts\Event\EventTransaction;

/**
 * In-process delivery (spec 7.1 steps 3–5): routes each envelope to the consumers subscribed to its
 * type, each with an EventTransaction for the event's scope. If any consumer fails, publish() fails
 * and the relay retries the whole event; consumers that already succeeded skip on their receipt.
 */
final class Dispatcher implements Publisher
{
    /** @var array<string, list<Consumer>> event type => consumers */
    private array $routes = [];

    /**
     * @param iterable<Consumer> $consumers
     * @param \Closure(array<string, mixed>): EventTransaction $transactionFor
     */
    public function __construct(iterable $consumers, private readonly \Closure $transactionFor)
    {
        $names = [];
        foreach ($consumers as $consumer) {
            $name = $consumer->name();
            if ($name === '' || isset($names[$name])) {
                throw new \InvalidArgumentException("Consumer names must be unique and non-empty ('{$name}').");
            }
            $names[$name] = true;
            foreach ($consumer->subscribesTo() as $type) {
                $this->routes[$type][] = $consumer;
            }
        }
    }

    public function publish(array $envelope): void
    {
        if (!\is_string($envelope['event_id'] ?? null) || !\is_string($envelope['event_type'] ?? null)) {
            throw new \InvalidArgumentException('Not an event envelope.');
        }
        $failures = [];
        foreach ($this->routes[$envelope['event_type']] ?? [] as $consumer) {
            try {
                $consumer->handle($envelope, ($this->transactionFor)($envelope));
            } catch (\Throwable $e) {
                $failures[] = $consumer->name();
                $last = $e;
            }
        }
        if ($failures !== []) {
            // Every consumer got its chance; the event is retried for the ones that failed.
            throw new \RuntimeException('Consumers failed: ' . implode(', ', $failures), 0, $last);
        }
    }
}
