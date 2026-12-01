<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Event\EventTransaction;
use SiloKit\Core\Database\SiloTransaction;

/**
 * Receipt and effect in one transaction: INSERT ... ON CONFLICT DO NOTHING on (consumer, event_id);
 * no row inserted means a duplicate, and the effect does not run. Silo events use the Silo database
 * (row-level security); Hub events use the Hub. UNTESTED against PostgreSQL until CI runs.
 */
final class PgEventTransaction implements EventTransaction
{
    /** @param \Closure(callable(\PDO): mixed): mixed $inTransaction */
    private function __construct(private readonly string $insert, private readonly array $extra, private readonly \Closure $inTransaction)
    {
    }

    public static function silo(SiloTransaction $tx, SiloContext $context): self
    {
        return new self('INSERT INTO silokit_consumer_receipts (silo_id, consumer, event_id) VALUES (:silo, :consumer, :event) ON CONFLICT DO NOTHING',
            ['silo' => $context->siloId->value], static fn (callable $work): mixed => $tx->run($context, $work));
    }

    public static function hub(\PDO $hub): self
    {
        return new self('INSERT INTO silokit_hub_consumer_receipts (consumer, event_id) VALUES (:consumer, :event) ON CONFLICT DO NOTHING', [],
            static function (callable $work) use ($hub): mixed {
                $hub->beginTransaction();
                try {
                    $result = $work($hub);
                    $hub->commit();

                    return $result;
                } catch (\Throwable $e) {
                    $hub->rollBack();
                    throw $e;
                }
            });
    }

    public function run(string $consumer, string $eventId, callable $effect): bool
    {
        return ($this->inTransaction)(function (\PDO $pdo) use ($consumer, $eventId, $effect): bool {
            $q = $pdo->prepare($this->insert);
            $q->execute($this->extra + ['consumer' => $consumer, 'event' => $eventId]);
            if ($q->rowCount() !== 1) {
                return false;
            }
            $effect($pdo);

            return true;
        });
    }
}
