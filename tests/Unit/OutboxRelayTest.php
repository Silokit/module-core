<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Core\Event\OutboxRelay;
use SiloKit\Core\Event\Publisher;
use SiloKit\Core\Tests\Doubles\InMemoryOutboxStore;

/** Spec 14.4: failed event deliveries retry safely. */
final class OutboxRelayTest extends TestCase
{
    private InMemoryOutboxStore $store;
    /** @var list<string> */
    private array $delivered = [];
    private int $failuresLeft = 0;

    protected function setUp(): void
    {
        $this->store = new InMemoryOutboxStore();
        $this->store->add('evt_1', ['event_id' => 'evt_1']);
    }

    private function relay(int $maxAttempts = 3): OutboxRelay
    {
        $publisher = new class($this) implements Publisher {
            public function __construct(private readonly OutboxRelayTest $t)
            {
            }

            public function publish(array $envelope): void
            {
                $this->t->deliver($envelope['event_id']);
            }
        };

        return new OutboxRelay($this->store, $publisher, $maxAttempts, leaseSeconds: 30);
    }

    public function deliver(string $id): void
    {
        if ($this->failuresLeft-- > 0) {
            throw new SiloKitException(ErrorCode::RateLimited);
        }
        $this->delivered[] = $id;
    }

    public function testFailuresBackOffThenPublishExactlyOnce(): void
    {
        $this->failuresLeft = 2;
        $relay = $this->relay();
        self::assertSame(['published' => 0, 'retried' => 1, 'dead_lettered' => 0], $relay->runOnce());
        self::assertSame('RATE_LIMITED', $this->store->messages['evt_1']['error']);
        self::assertSame(['published' => 0, 'retried' => 0, 'dead_lettered' => 0], $relay->runOnce(), 'not before its backoff');

        $this->store->now += OutboxRelay::backoff(1);
        self::assertSame(1, $relay->runOnce()['retried']);
        $this->store->now += OutboxRelay::backoff(2);
        self::assertSame(1, $relay->runOnce()['published']);
        self::assertSame(0, array_sum($relay->runOnce()));
        self::assertSame(['evt_1'], $this->delivered);
    }

    public function testExhaustedMessagesAreDeadLetteredNotRetriedForever(): void
    {
        $this->failuresLeft = 99;
        $relay = $this->relay(maxAttempts: 2);
        $relay->runOnce();
        $this->store->now += 3600;
        self::assertSame(['published' => 0, 'retried' => 0, 'dead_lettered' => 1], $relay->runOnce());
        $this->store->now += 86400;
        self::assertSame(0, array_sum($relay->runOnce()));
        self::assertSame('dead_lettered', $this->store->messages['evt_1']['status']);
    }

    public function testAnExpiredLeaseHolderCannotOverwriteTheNewHolder(): void
    {
        $first = $this->store->claim(10, 'worker-a', 30);
        self::assertCount(1, $first);
        $this->store->now += 31; // worker A stalls past its lease
        self::assertCount(1, $this->store->claim(10, 'worker-b', 30));
        $this->store->published('evt_1', 'worker-a'); // stale settle: ignored
        self::assertSame(['publishing', 'worker-b'], [$this->store->messages['evt_1']['status'], $this->store->messages['evt_1']['token']]);
        $this->store->published('evt_1', 'worker-b');
        self::assertSame('published', $this->store->messages['evt_1']['status']);
    }

    public function testBackoffGrowsAndIsCapped(): void
    {
        self::assertSame([2, 4, 8, 3600, 3600], [OutboxRelay::backoff(1), OutboxRelay::backoff(2), OutboxRelay::backoff(3), OutboxRelay::backoff(12), OutboxRelay::backoff(40)]);
    }
}
