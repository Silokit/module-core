<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Audit\Checkpointer;
use SiloKit\Core\Audit\CheckpointVerifier;
use SiloKit\Core\Audit\FileCheckpointStore;
use SiloKit\Core\Audit\FileSigningKeys;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;

final class FileAuditAdaptersTest extends TestCase
{
    private const KEY = 'vault://audit/checkpoint-2026';

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/silokit-test-' . bin2hex(random_bytes(6));
        mkdir($this->dir, 0700);
    }

    protected function tearDown(): void
    {
        exec('chmod -R u+w ' . escapeshellarg($this->dir) . ' && rm -rf ' . escapeshellarg($this->dir));
    }

    public function testFileKeysAndStoreCheckpointAndVerifyEndToEnd(): void
    {
        $keys = new FileSigningKeys("{$this->dir}/keys");
        $keys->generate(self::KEY);
        self::assertSame('0600', substr(sprintf('%o', fileperms("{$this->dir}/keys/audit/checkpoint-2026.sk")), -4));

        $log = new InMemoryAuditLog();
        (new AuditRecorder($log, new FixedClock()))->record(Contexts::persona(['buyer']), 'CREATE', 'order', null, AuditResult::Success);
        $stream = Scope::silo(SiloId::of('SILO-MY-FAKA-ZA'));
        $store = new FileCheckpointStore("{$this->dir}/checkpoints");
        $cp = (new Checkpointer($keys, $store, new FixedClock(), self::KEY))->checkpoint($stream, $log);

        $file = substr($cp['immutable_copy_ref'], 7);
        self::assertSame('0444', substr(sprintf('%o', fileperms($file)), -4), 'read-only once written');
        self::assertSame($cp, $store->latest($stream->toContract()));
        self::assertSame([], (new CheckpointVerifier($keys))->verify($log->records($stream), $store->latest($stream->toContract())));
    }

    public function testLooseSecretKeysOverwritesAndPathTricksAreRefused(): void
    {
        $keys = new FileSigningKeys("{$this->dir}/keys");
        $keys->generate(self::KEY);
        try {
            $keys->generate(self::KEY);
            self::fail('Overwrote a key.');
        } catch (\RuntimeException $e) {
            self::assertNotInstanceOf(\PHPUnit\Framework\AssertionFailedError::class, $e, 'fail() is a RuntimeException too');
        }
        chmod("{$this->dir}/keys/audit/checkpoint-2026.sk", 0644);
        try {
            $keys->secretKey(self::KEY);
            self::fail('Used a world-readable secret key.');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('0600', $e->getMessage());
        }
        self::assertSame(SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES, \strlen($keys->publicKey(self::KEY)), 'public keys may be readable');

        foreach (['vault://../../etc/passwd', 'vault://audit/../x', 'vault://audit/key.sk', '/etc/key', 'vault://'] as $bad) {
            try {
                $keys->publicKey($bad);
                self::fail("Accepted {$bad}");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testCheckpointsAreWriteOnceAndLatestIsNumeric(): void
    {
        $store = new FileCheckpointStore("{$this->dir}/cp");
        $stream = ['type' => 'silo', 'silo_id' => 'SILO-MY-FAKA-ZA'];
        foreach (['9', '10'] as $seq) {
            $store->put(['stream' => $stream, 'sequence' => $seq, 'immutable_copy_ref' => $store->locationFor($stream, $seq)]);
        }
        self::assertSame('10', $store->latest($stream)['sequence'], '10 is newer than 9');
        self::assertNull($store->latest(['type' => 'hub']));

        foreach ([
            ['stream' => $stream, 'sequence' => '10', 'immutable_copy_ref' => $store->locationFor($stream, '10')],
            ['stream' => $stream, 'sequence' => '11', 'immutable_copy_ref' => 'file:///tmp/elsewhere.json'],
        ] as $bad) {
            try {
                $store->put($bad);
                self::fail('Accepted ' . $bad['immutable_copy_ref']);
            } catch (\RuntimeException $e) {
                self::assertNotInstanceOf(\PHPUnit\Framework\AssertionFailedError::class, $e, 'fail() is a RuntimeException too');
            }
        }
        // Exclusive create is the primary guard, not just the read-only mode: even if the file is
        // made writable (as root or by someone resetting permissions), put() must refuse.
        $existing = substr($store->locationFor($stream, '10'), 7);
        chmod($existing, 0644);
        try {
            $store->put(['stream' => $stream, 'sequence' => '10', 'immutable_copy_ref' => $store->locationFor($stream, '10'), 'forged' => true]);
            self::fail('Overwrote a writable checkpoint.');
        } catch (\RuntimeException) {
            self::assertArrayNotHasKey('forged', $store->latest($stream));
        }

        $this->expectException(\InvalidArgumentException::class);
        $store->locationFor(['type' => 'silo', 'silo_id' => '../../etc'], '1');
    }
}
