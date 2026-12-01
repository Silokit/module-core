<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Core\Postgres\PgEventTransaction;

/** Spec 7.1 step 5 in PostgreSQL: receipt and effect commit together; duplicates skip. */
final class ConsumerReceiptsPgTest extends PgTestCase
{
    public function testReceiptCommitsWithTheEffectAndDuplicatesSkip(): void
    {
        $context = self::context('SILO-EVT');
        $tx = PgEventTransaction::silo(self::tx(), $context);
        $event = 'evt_01J00000000000000000000EV1';
        $effect = static function (\PDO $pdo): void {
            $pdo->exec("INSERT INTO silokit_outbox_messages (silo_id, event_id, event) VALUES ('SILO-EVT', 'evt_01J00000000000000000000EV2', '{}'::jsonb)");
        };

        try {
            $tx->run('wallet', $event, static function (\PDO $pdo) use ($effect): never {
                $effect($pdo);
                throw new \RuntimeException('consumer failed');
            });
        } catch (\RuntimeException) {
        }
        $count = static fn (string $t): int => (int) self::$admin->query("SELECT count(*) FROM {$t} WHERE silo_id = 'SILO-EVT'")->fetchColumn();
        self::assertSame([0, 0], [$count('silokit_consumer_receipts'), $count('silokit_outbox_messages')], 'both rolled back');

        self::assertTrue($tx->run('wallet', $event, $effect));
        self::assertFalse($tx->run('wallet', $event, static function (): never { throw new \LogicException('must not run'); }));
        self::assertTrue($tx->run('ledger', $event, static function (): void {}), 'another consumer is independent');
        self::assertSame([2, 1], [$count('silokit_consumer_receipts'), $count('silokit_outbox_messages')]);
    }
}
