<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Event\Consumer;
use SiloKit\Contracts\Event\EventTransaction;
use SiloKit\Core\Event\Dispatcher;
use SiloKit\Core\Event\OutboxRelay;
use SiloKit\Core\Tests\Doubles\InMemoryEventTransaction;
use SiloKit\Core\Tests\Doubles\InMemoryOutboxStore;

/** Spec 7.1: consumers tolerate duplicates; the receipt commits with the effect; failures retry. */
final class DispatcherTest extends TestCase
{
    private InMemoryEventTransaction $tx;

    protected function setUp(): void
    {
        $this->tx = new InMemoryEventTransaction();
    }

    private function consumer(string $name, array $types, int &$failuresLeft = 0): Consumer
    {
        return new class($name, $types, $failuresLeft) implements Consumer {
            public function __construct(private readonly string $name, private readonly array $types, private int &$failuresLeft)
            {
            }

            public function name(): string
            {
                return $this->name;
            }

            public function subscribesTo(): array
            {
                return $this->types;
            }

            public function handle(array $envelope, EventTransaction $tx): void
            {
                $tx->run($this->name, $envelope['event_id'], function ($db) use ($envelope): void {
                    $db->write("{$this->name}:{$envelope['event_id']}");
                    if ($this->failuresLeft-- > 0) {
                        throw new \RuntimeException('downstream unavailable');
                    }
                });
            }
        };
    }

    private function dispatcher(Consumer ...$consumers): Dispatcher
    {
        return new Dispatcher($consumers, fn (array $e): EventTransaction => $this->tx);
    }

    public function testDuplicatesAreSkippedAndRoutingFollowsSubscriptions(): void
    {
        $d = $this->dispatcher($this->consumer('wallet', ['EscrowReleased']), $this->consumer('mailer', ['EscrowReleased', 'OrderCreated']));
        $released = ['event_id' => 'evt_1', 'event_type' => 'EscrowReleased'];
        $d->publish($released);
        $d->publish($released); // at-least-once: delivered again
        $d->publish(['event_id' => 'evt_2', 'event_type' => 'OrderCreated']);
        $d->publish(['event_id' => 'evt_3', 'event_type' => 'Unsubscribed']);
        self::assertSame(['wallet:evt_1', 'mailer:evt_1', 'mailer:evt_2'], $this->tx->effects);
    }

    public function testAFailedConsumerIsRetriedWithoutRepeatingOthersOrLeavingHalfAnEffect(): void
    {
        $fails = 1;
        $d = $this->dispatcher($this->consumer('wallet', ['EscrowReleased']), $this->consumer('ledger', ['EscrowReleased'], $fails));
        $store = new InMemoryOutboxStore();
        $store->add('evt_1', ['event_id' => 'evt_1', 'event_type' => 'EscrowReleased']);
        $relay = new OutboxRelay($store, $d, maxAttempts: 5);

        self::assertSame(1, $relay->runOnce()['retried']);
        self::assertSame(['wallet:evt_1'], $this->tx->effects, "the failed consumer's effect rolled back with its receipt");
        $store->now += OutboxRelay::backoff(1);
        self::assertSame(1, $relay->runOnce()['published']);
        self::assertSame(['wallet:evt_1', 'ledger:evt_1'], $this->tx->effects, 'wallet not repeated; ledger applied once');
    }

    public function testOneFailingConsumerDoesNotHoldBackTheOthers(): void
    {
        $fails = 1;
        $d = $this->dispatcher($this->consumer('ledger', ['EscrowReleased'], $fails), $this->consumer('wallet', ['EscrowReleased']));
        try {
            $d->publish(['event_id' => 'evt_1', 'event_type' => 'EscrowReleased']);
            self::fail('The failure must surface so the relay retries.');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('ledger', $e->getMessage());
        }
        self::assertSame(['wallet:evt_1'], $this->tx->effects, 'wallet still delivered in the same round');
    }

    public function testConsumerNamesMustBeUnique(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->dispatcher($this->consumer('wallet', ['A']), $this->consumer('wallet', ['B']));
    }
}
