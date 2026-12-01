<?php

declare(strict_types=1);

namespace SiloKit\Core\Database;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;

/**
 * The only way to touch a Silo database (spec 3.3.3, 3.3.4). Each unit of work runs in one
 * transaction whose Silo is set with set_config(..., is_local => true): PostgreSQL clears it at
 * COMMIT or ROLLBACK, so a pooled connection can't carry one Silo's context into the next request.
 * Row-level security on every Silo table reads that setting.
 */
final class SiloTransaction
{
    public function __construct(private readonly PgConnections $connections)
    {
    }

    /**
     * @template T
     * @param callable(\PDO): T $work
     * @return T
     */
    public function run(SiloContext $context, callable $work): mixed
    {
        $pdo = $this->connections->get($context->connection);
        if ($pdo->inTransaction()) {
            // A transaction left open would carry its Silo setting into this one.
            throw new SiloKitException(ErrorCode::SiloContextUnverified, 'Connection already has an open transaction.');
        }

        $pdo->beginTransaction();
        try {
            $set = $pdo->prepare("SELECT set_config('silokit.silo_id', :silo, true), set_config('silokit.request_id', :request, true)");
            $set->execute(['silo' => $context->siloId->value, 'request' => $context->requestId->value]);
            $check = $pdo->query("SELECT current_setting('silokit.silo_id', true)")->fetchColumn();
            if ($check !== $context->siloId->value) {
                throw new SiloKitException(ErrorCode::SiloContextUnverified, 'Silo context could not be established.');
            }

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
