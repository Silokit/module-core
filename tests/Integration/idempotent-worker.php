<?php

declare(strict_types=1);

// A second process for IdempotentWorkPgTest: runs the same idempotent unit of work while the test's own is still
// open, and prints {"ran": bool, "result": ...} or {"error": "..."}.
// Args: dsn, role, password, silo, service principal id, operation, key, request JSON.

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;
use SiloKit\Core\Database\PgConnections;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Postgres\PgSiloWork;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;

require \dirname(__DIR__, 2) . '/vendor/autoload.php';

[, $dsn, $role, $password, $silo, $principal, $operation, $key, $request] = $argv;
$c = Contexts::service(Id::of(IdType::ServicePrincipal, $principal), $silo);
$context = new SiloContext($c->siloId, $c->principal, $c->requestId, $c->correlationId, $c->security, $c->roles, 'silo_main', $c->membershipVerifiedAt);
$work = new PgSiloWork(new SiloTransaction(new PgConnections(['silo_main' => ['dsn' => $dsn, 'username' => $role, 'password' => $password]])), new FixedClock());
$ran = false;
try {
    $result = $work->runIdempotent($context, $operation, IdempotencyKey::of($key), json_decode($request, true, flags: JSON_THROW_ON_ERROR),
        function (WorkTransaction $tx) use (&$ran): array {
            $ran = true;
            $tx->connection()->exec('INSERT INTO idem_effects DEFAULT VALUES');

            return ['by' => 'worker'];
        });
    echo json_encode(['ran' => $ran, 'result' => $result], JSON_THROW_ON_ERROR);
} catch (SiloKitException $e) {
    echo json_encode(['error' => $e->errorCode->value], JSON_THROW_ON_ERROR);
}
