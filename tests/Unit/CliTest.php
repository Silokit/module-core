<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Core\Console\Cli;
use SiloKit\Core\Operations;

final class CliTest extends TestCase
{
    private string $dir;
    /** @var resource */
    private $out;
    /** @var resource */
    private $err;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/silokit-cli-' . bin2hex(random_bytes(6));
        mkdir($this->dir, 0700);
        $this->out = fopen('php://memory', 'w+');
        $this->err = fopen('php://memory', 'w+');
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->dir));
    }

    private function cli(array $env = [], ?\Closure $ops = null): Cli
    {
        return new Cli($env, $this->out, $this->err, $ops);
    }

    private function captured(): string
    {
        rewind($this->out);
        rewind($this->err);

        return stream_get_contents($this->out) . stream_get_contents($this->err);
    }

    private function yaml(string $env, string $mode, string $money = 'false'): string
    {
        $file = "{$this->dir}/silokit-" . bin2hex(random_bytes(3)) . '.yaml';
        file_put_contents($file, "contracts_version: 0.2.0\napplication:\n  name: faka\n  source_directory: src/MyFaka\nreal_money: {$money}\n"
            . "security_mode: {$mode}\nenvironment: {$env}\nmodules:\n  - name: stokvel\n    version: 1.0.0\n");

        return $file;
    }

    public function testHelpAndUsageErrors(): void
    {
        self::assertSame(0, $this->cli()->run([]));
        self::assertSame(2, $this->cli()->run(['frobnicate']));
        self::assertSame(2, $this->cli()->run(['migrate:silo']));
        self::assertSame(2, $this->cli()->run(['outbox:relay-hub', '0']));
        self::assertSame(2, $this->cli()->run(['migrate:hub']), 'no SILOKIT_OPERATIONS_CONFIG');
        self::assertStringContainsString('SILOKIT_OPERATIONS_CONFIG', $this->captured());
    }

    public function testConfigCheck(): void
    {
        self::assertSame(0, $this->cli()->run(['config:check', $this->yaml('production', 'guard_dog')]));
        self::assertStringContainsString('OK: faka (production, Sniffer Dog guard_dog, 1 modules', $this->captured());
        self::assertSame(1, $this->cli()->run(['config:check', $this->yaml('production', 'puppy')]));
        self::assertSame(1, $this->cli()->run(['config:check', $this->yaml('staging', 'guard_dog', 'true')]));
        self::assertSame(1, $this->cli()->run(['config:check', "{$this->dir}/missing.yaml"]));
        self::assertStringContainsString('real_money cannot be enabled', $this->captured());
    }

    public function testKeysGenerate(): void
    {
        self::assertSame(2, $this->cli()->run(['keys:generate', 'vault://audit/k1']), 'needs SILOKIT_KEYS_DIR');
        $env = ['SILOKIT_KEYS_DIR' => "{$this->dir}/keys"];
        self::assertSame(0, $this->cli($env)->run(['keys:generate', 'vault://audit/k1']));
        self::assertFileExists("{$this->dir}/keys/audit/k1.sk");
        self::assertSame(1, $this->cli($env)->run(['keys:generate', 'vault://audit/k1']), 'never overwrites');
        self::assertSame(1, $this->cli($env)->run(['keys:generate', 'vault://../escape']));
    }

    public function testDatabaseFailuresNeverPrintConnectionDetails(): void
    {
        $failing = static function (): Operations {
            throw new \PDOException('SQLSTATE[08006] connection to host=db.internal password=hunter2 failed');
        };
        self::assertSame(1, $this->cli([], $failing)->run(['migrate:hub']));
        $out = $this->captured();
        self::assertStringContainsString('database error', $out);
        self::assertStringNotContainsString('hunter2', $out);
        self::assertStringNotContainsString('db.internal', $out);
    }
}
