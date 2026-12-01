<?php

declare(strict_types=1);

namespace SiloKit\Core\Database;

use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;

/**
 * Named PostgreSQL connections (P13: PostgreSQL only for Foundation v1). Configuration supplies DSN
 * and credentials, e.g. from environment or the vault; the Silo registry only ever holds an opaque
 * placement reference that maps to a name here. Connections open lazily, one per name per process.
 */
final class PgConnections
{
    /** @var array<string, \PDO> */
    private array $open = [];

    /** @param array<string, array{dsn: string, username: string, password: string}> $config name => settings */
    public function __construct(private readonly array $config)
    {
    }

    public function has(string $name): bool
    {
        return isset($this->config[$name]);
    }

    /** @throws SiloKitException SILO_CONTEXT_UNVERIFIED when the name isn't configured or can't connect */
    public function get(string $name): \PDO
    {
        if (isset($this->open[$name])) {
            return $this->open[$name];
        }
        $settings = $this->config[$name] ?? throw new SiloKitException(ErrorCode::SiloContextUnverified, "Connection '{$name}' is not configured.");
        if (!\extension_loaded('pdo_pgsql')) {
            throw new SiloKitException(ErrorCode::SiloContextUnverified, 'The pdo_pgsql extension is required.');
        }
        if (!str_starts_with($settings['dsn'], 'pgsql:')) {
            throw new SiloKitException(ErrorCode::SiloContextUnverified, 'Only PostgreSQL connections are supported.');
        }

        try {
            $pdo = new \PDO($settings['dsn'], $settings['username'], $settings['password'], [
                \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_EMULATE_PREPARES => false,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
                \PDO::ATTR_STRINGIFY_FETCHES => false,
            ]);
        } catch (\PDOException $e) {
            // Never surface the DSN or credentials.
            throw new SiloKitException(ErrorCode::SiloContextUnverified, "Connection '{$name}' failed.");
        }

        return $this->open[$name] = $pdo;
    }
}
