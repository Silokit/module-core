<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Core\Database\SiloTransaction;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyStore;

/** Active document from `silokit_policy_documents`. UNTESTED against PostgreSQL until CI runs. */
final class PgPolicyStore implements PolicyStore
{
    public function __construct(private readonly SiloTransaction $tx)
    {
    }

    public function activeFor(SiloContext $context): ?PolicyDocument
    {
        $json = $this->tx->run($context, static fn (\PDO $pdo): string|false =>
            $pdo->query('SELECT document::text FROM silokit_policy_documents WHERE active LIMIT 1')->fetchColumn());

        return $json === false ? null : PolicyDocument::fromContract(json_decode($json, true, flags: JSON_THROW_ON_ERROR));
    }
}
