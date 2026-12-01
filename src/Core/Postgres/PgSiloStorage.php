<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Database\MaintenanceTransaction;
use SiloKit\Core\Lifecycle\SiloStorage;
use SiloKit\Core\Lifecycle\Tombstone;

/**
 * Silo-database side of the lifecycle, over a *maintenance* connection per placement (a role allowed
 * to migrate and to erase; the application role can do neither). Erasure removes the Silo's
 * operational rows and keeps its audit records under restricted retention (spec 9.2). Modules with
 * their own tables register an eraser later. UNTESTED against PostgreSQL until CI runs.
 */
final class PgSiloStorage implements SiloStorage
{
    /** Core tables erased for a Silo. Audit is deliberately absent: it is retained, never erased here. */
    public const ERASABLE = ['silokit_idempotency_records', 'silokit_outbox_messages', 'silokit_policy_documents', 'silokit_consumer_receipts'];

    public function __construct(private readonly MaintenanceTransaction $maintenance, private readonly string $siloMigrations)
    {
    }

    public function prepare(SiloId $siloId, string $placementRef): void
    {
        (new Migrator())->migrate($this->maintenance->connectionFor($placementRef), $this->siloMigrations);
    }

    public function apply(Tombstone $tombstone, string $placementRef): void
    {
        if ($tombstone->subjectType !== 'silo' || $tombstone->instruction !== 'erase') {
            throw new \DomainException("Tombstone {$tombstone->tombstoneId} ({$tombstone->subjectType}/{$tombstone->instruction}) needs a module eraser.");
        }
        // MaintenanceTransaction sets the Silo context: row-level security is forced, so without it
        // every DELETE would match nothing and erasure would silently do nothing.
        $this->maintenance->run($placementRef, $tombstone->siloId, static function (\PDO $pdo) use ($tombstone): void {
            foreach (self::ERASABLE as $table) {
                $pdo->prepare("DELETE FROM {$table} WHERE silo_id = :silo")->execute(['silo' => $tombstone->siloId->value]);
            }
        });
    }
}
