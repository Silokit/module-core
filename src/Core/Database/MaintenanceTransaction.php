<?php

declare(strict_types=1);

namespace SiloKit\Core\Database;

use SiloKit\Contracts\Identifier\SiloId;

/**
 * A transaction on a placement's maintenance connection with the Silo context set. Row-level
 * security is forced on Silo tables, so even the maintenance role sees and changes nothing without
 * it. The one place operations code (erasure, recovery, checkpoints) gets Silo access.
 */
final class MaintenanceTransaction
{
    /** @param array<string, string> $maintenance placement_ref => connection name */
    public function __construct(private readonly PgConnections $connections, private readonly array $maintenance)
    {
    }

    public function connectionFor(string $placementRef): \PDO
    {
        $name = $this->maintenance[$placementRef] ?? throw new \RuntimeException("No maintenance connection for placement '{$placementRef}'.");

        return $this->connections->get($name);
    }

    /**
     * @template T
     * @param callable(\PDO): T $work
     * @return T
     */
    public function run(string $placementRef, SiloId $siloId, callable $work): mixed
    {
        $pdo = $this->connectionFor($placementRef);
        $pdo->beginTransaction();
        try {
            $pdo->prepare("SELECT set_config('silokit.silo_id', :silo, true)")->execute(['silo' => $siloId->value]);
            $result = $work($pdo);
            $pdo->commit();

            return $result;
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }
}
