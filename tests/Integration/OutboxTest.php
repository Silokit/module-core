<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Event\OutboxRelay;
use SiloKit\Core\Event\Publisher;
use SiloKit\Core\Postgres\PgOutbox;
use SiloKit\Core\Postgres\PgOutboxStore;

/** Spec 7.1 and 14.4: events commit with the business change; failed deliveries retry safely. */
final class OutboxTest extends PgTestCase
{
    private static function event(string $silo): EventEnvelope
    {
        $c = self::context($silo);

        return new EventEnvelope(Id::generate(IdType::Event), 'OrderCreated', 1, Scope::silo($c->siloId), 'order',
            'ord_01J00000000000000000000001', 1, Timestamp::parse('2026-12-01T10:00:00Z'), 'module-core', $c->correlationId,
            null, $c->requestId, ['order_id' => 'ord_01J00000000000000000000001']);
    }

    private static function pending(string $silo): int
    {
        return (int) self::$admin->query("SELECT count(*) FROM silokit_outbox_messages WHERE silo_id = '{$silo}'")->fetchColumn();
    }

    public function testEventsCommitAndRollBackWithTheBusinessChange(): void
    {
        $context = self::context('SILO-OBX');
        try {
            self::tx()->run($context, function (\PDO $p) use ($context): never {
                (new PgOutbox($p, $context->siloId))->add(self::event('SILO-OBX'));
                throw new \RuntimeException('business change failed');
            });
        } catch (\RuntimeException) {
        }
        self::assertSame(0, self::pending('SILO-OBX'));

        self::tx()->run($context, fn (\PDO $p) => (new PgOutbox($p, $context->siloId))->add(self::event('SILO-OBX')));
        self::assertSame(1, self::pending('SILO-OBX'));

        $this->expectException(\LogicException::class);
        (new PgOutbox(self::appConnections()->get('silo_main'), $context->siloId))->add(self::event('SILO-OBX'));
    }

    public function testRelayRetriesThenPublishesThenDeadLetters(): void
    {
        $context = self::context('SILO-RLY', ['outbox_worker']);
        self::tx()->run($context, function (\PDO $p) use ($context): void {
            $outbox = new PgOutbox($p, $context->siloId);
            $outbox->add(self::event('SILO-RLY'));
        });
        $publisher = new class implements Publisher {
            public int $failuresLeft = 1;
            public array $published = [];

            public function publish(array $envelope): void
            {
                if ($this->failuresLeft-- > 0) {
                    throw new \RuntimeException('broker down');
                }
                $this->published[] = $envelope['event_id'];
            }
        };
        $relay = new OutboxRelay(PgOutboxStore::silo(self::tx(), $context), $publisher, maxAttempts: 2);

        self::assertSame(['published' => 0, 'retried' => 1, 'dead_lettered' => 0], $relay->runOnce());
        self::$admin->exec("UPDATE silokit_outbox_messages SET next_attempt_at = now() WHERE silo_id = 'SILO-RLY'"); // skip the backoff
        self::assertSame(['published' => 1, 'retried' => 0, 'dead_lettered' => 0], $relay->runOnce());
        self::assertSame(['published' => 0, 'retried' => 0, 'dead_lettered' => 0], $relay->runOnce(), 'published once only');
        self::assertCount(1, $publisher->published);

        self::tx()->run($context, fn (\PDO $p) => (new PgOutbox($p, $context->siloId))->add(self::event('SILO-RLY')));
        $publisher->failuresLeft = 99;
        $relay->runOnce();
        self::$admin->exec("UPDATE silokit_outbox_messages SET next_attempt_at = now() WHERE silo_id = 'SILO-RLY' AND status = 'pending'");
        self::assertSame(['published' => 0, 'retried' => 0, 'dead_lettered' => 1], $relay->runOnce());
    }
}
