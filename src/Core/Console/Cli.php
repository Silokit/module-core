<?php

declare(strict_types=1);

namespace SiloKit\Core\Console;

use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Audit\FileSigningKeys;
use SiloKit\Core\Config\AppConfig;
use SiloKit\Core\Kernel;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Operations;
use SiloKit\Core\Time\SystemClock;

/**
 * `silokit` operations CLI. Exit codes: 0 success, 1 failure, 2 usage error.
 * Database commands read infrastructure configuration from the PHP file named by
 * SILOKIT_OPERATIONS_CONFIG (it returns an array; take credentials from the environment there).
 * Never prints secrets: connection failures are reported without DSNs or passwords.
 */
final class Cli
{
    private const HELP = <<<'TXT'
        silokit — SiloKit Core operations

          config:check [path]            Validate silokit.yaml (default: ./silokit.yaml)
          keys:generate <vault://ref>    Create an Ed25519 audit-signing key pair (SILOKIT_KEYS_DIR)
          migrate:hub                    Apply Hub migrations (additive only)
          migrate:silo <placement>       Apply Silo migrations at a placement
          audit:checkpoint <SILO-ID|hub> Sign and store a checkpoint of an audit stream
          outbox:relay <SILO-ID> [batch] Deliver one batch of a Silo's events, as its worker principal
          outbox:relay-hub [batch]       Deliver one batch of Hub events to module consumers
          help                           Show this help

        TXT;

    /** @var resource */
    private $out;
    /** @var resource */
    private $err;
    /** @var \Closure(): Operations */
    private \Closure $operations;

    /**
     * @param array<string, string> $env
     * @param resource|null $out
     * @param resource|null $err
     * @param (\Closure(): Operations)|null $operations test seam
     */
    public function __construct(private readonly array $env, $out = null, $err = null, ?\Closure $operations = null)
    {
        $this->out = $out ?? STDOUT;
        $this->err = $err ?? STDERR;
        $this->operations = $operations ?? fn (): Operations => $this->bootOperations();
    }

    /** @param list<string> $argv without the program name */
    public function run(array $argv): int
    {
        $command = $argv[0] ?? 'help';
        $args = \array_slice($argv, 1);
        try {
            return match ($command) {
                'help', '--help', '-h' => $this->say(self::HELP),
                'config:check' => $this->configCheck($args[0] ?? 'silokit.yaml'),
                'keys:generate' => $this->keysGenerate($this->arg($args, 'vault://ref')),
                'migrate:hub' => $this->listResult('Hub migrations applied', ($this->operations)()->migrateHub()),
                'migrate:silo' => $this->listResult('Silo migrations applied', ($this->operations)()->migrateSilo($this->arg($args, 'placement'))),
                'audit:checkpoint' => $this->checkpoint($this->arg($args, 'SILO-ID|hub')),
                'outbox:relay-hub' => $this->relayHub($args[0] ?? '100'),
                'outbox:relay' => $this->relaySilo($this->arg($args, 'SILO-ID'), $args[1] ?? '100'),
                default => $this->usage("Unknown command '{$command}'."),
            };
        } catch (UsageError $e) {
            return $this->usage($e->getMessage());
        } catch (ContractViolation $e) {
            fwrite($this->err, "Invalid: {$e->getMessage()}\n");

            return 1;
        } catch (\Throwable $e) {
            // \PDOException messages can carry connection details; report only the type.
            $message = $e instanceof \PDOException ? 'database error (' . $e::class . ')' : $e->getMessage();
            fwrite($this->err, "Failed: {$message}\n");

            return 1;
        }
    }

    private function configCheck(string $path): int
    {
        if (!is_file($path)) {
            fwrite($this->err, "Not found: {$path}\n");

            return 1;
        }
        $config = AppConfig::fromYamlFile($path);

        return $this->say("OK: {$config->applicationName} ({$config->environment}, Sniffer Dog {$config->securityMode}, "
            . \count($config->modules) . " modules, contracts {$config->contractsVersion})\n");
    }

    private function keysGenerate(string $ref): int
    {
        $dir = $this->env['SILOKIT_KEYS_DIR'] ?? throw new UsageError('Set SILOKIT_KEYS_DIR to the key directory.');
        (new FileSigningKeys($dir))->generate($ref);

        return $this->say("Created key pair for {$ref}. The secret key is readable by its owner only.\n");
    }

    private function checkpoint(string $target): int
    {
        $ops = ($this->operations)();
        $cp = $target === 'hub' ? $ops->checkpointHub() : $ops->checkpointSilo(SiloId::of($target));

        return $cp === null
            ? $this->say("Stream is empty; nothing to checkpoint.\n")
            : $this->say("Checkpoint at sequence {$cp['sequence']} ({$cp['head_hash']}) stored at {$cp['immutable_copy_ref']}\n");
    }

    private function relaySilo(string $silo, string $batch): int
    {
        $size = self::batch($batch);
        $ops = ($this->operations)();
        $c = $ops->siloOutboxWorker()->run(SiloId::of($silo), $ops->consumers(), $size);

        return $this->say("{$silo} outbox: {$c['published']} published, {$c['retried']} retried, {$c['dead_lettered']} dead-lettered\n");
    }

    private static function batch(string $batch): int
    {
        if (preg_match('/^[1-9][0-9]{0,3}$/D', $batch) !== 1) {
            throw new UsageError('batch must be 1–9999.');
        }

        return (int) $batch;
    }

    private function relayHub(string $batch): int
    {
        self::batch($batch);
        $ops = ($this->operations)();
        $c = $ops->hubRelay($ops->hubDispatcher())->runOnce((int) $batch);

        return $this->say("Hub outbox: {$c['published']} published, {$c['retried']} retried, {$c['dead_lettered']} dead-lettered\n");
    }

    private function bootOperations(): Operations
    {
        $file = $this->env['SILOKIT_OPERATIONS_CONFIG'] ?? throw new UsageError('Set SILOKIT_OPERATIONS_CONFIG to the operations config file.');
        if (!is_file($file)) {
            throw new UsageError("Operations config not found: {$file}");
        }
        $config = (static fn (string $f): mixed => require $f)($file);
        if (!\is_array($config)) {
            throw new UsageError('The operations config file must return an array.');
        }
        $clock = new SystemClock();
        $kernel = Kernel::postgres($config, new Registry([], Kernel::VERSION, Kernel::CONTRACTS_VERSION), $clock);

        return new Operations($config, $kernel, $clock);
    }

    /** @param list<string> $args */
    private function arg(array $args, string $name): string
    {
        return ($args[0] ?? '') !== '' ? $args[0] : throw new UsageError("Missing argument <{$name}>.");
    }

    /** @param list<string> $items */
    private function listResult(string $label, array $items): int
    {
        return $this->say($items === [] ? "{$label}: none (already up to date)\n" : "{$label}:\n  " . implode("\n  ", $items) . "\n");
    }

    private function say(string $text): int
    {
        fwrite($this->out, $text);

        return 0;
    }

    private function usage(string $message): int
    {
        fwrite($this->err, "{$message}\n\n" . self::HELP);

        return 2;
    }
}
