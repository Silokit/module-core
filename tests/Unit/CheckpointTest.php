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
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryCheckpointStore;
use SiloKit\Core\Tests\Doubles\TestSigningKeys;

/** Spec 14.4: audit tampering is prevented or detected, including a removed tail. */
final class CheckpointTest extends TestCase
{
    private const KEY = 'vault://audit/checkpoint-signing/2026';

    private InMemoryAuditLog $log;
    private Scope $stream;
    private TestSigningKeys $keys;
    private InMemoryCheckpointStore $store;
    private Checkpointer $checkpointer;

    protected function setUp(): void
    {
        $this->log = new InMemoryAuditLog();
        $this->stream = Scope::silo(SiloId::of('SILO-MY-FAKA-ZA'));
        $this->keys = new TestSigningKeys();
        $this->store = new InMemoryCheckpointStore();
        $this->checkpointer = new Checkpointer($this->keys, $this->store, new FixedClock(), self::KEY);
        $recorder = new AuditRecorder($this->log, new FixedClock());
        foreach (['CREATE', 'PAY', 'RELEASE'] as $action) {
            $recorder->record(Contexts::persona(['buyer']), $action, 'order', null, AuditResult::Success);
        }
    }

    private function verify(array $records, array $checkpoint): array
    {
        return (new CheckpointVerifier($this->keys))->verify($records, $checkpoint);
    }

    public function testSignedCheckpointVerifiesTheIntactStream(): void
    {
        $cp = $this->checkpointer->checkpoint($this->stream, $this->log);
        self::assertSame(['3', 'ed25519', self::KEY], [$cp['sequence'], $cp['algorithm'], $cp['signing_key_ref']]);
        self::assertSame($cp, $this->store->latest($this->stream->toContract()));
        self::assertSame([], $this->verify($this->log->records($this->stream), $cp));
        self::assertNull($this->checkpointer->checkpoint(Scope::silo(SiloId::of('SILO-EMPTY-ZA')), $this->log));
    }

    public function testRemovedTailEditsAndForgedCheckpointsAreDetected(): void
    {
        $cp = $this->checkpointer->checkpoint($this->stream, $this->log);
        $records = $this->log->records($this->stream);

        self::assertSame(['chain_does_not_reach_checkpoint'], $this->verify(\array_slice($records, 0, 2), $cp), 'tail removed');
        $edited = $records;
        $edited[1]['result'] = 'denied';
        self::assertSame(['chain_does_not_reach_checkpoint'], $this->verify($edited, $cp));

        // Moving the checkpoint back to hide a removed tail breaks the signature.
        $forged = ['sequence' => '2', 'head_hash' => $records[1]['hash']] + $cp;
        self::assertSame(['checkpoint_signature_invalid'], $this->verify(\array_slice($records, 0, 2), $forged));

        // A checkpoint signed with another key, or pointing elsewhere, doesn't verify.
        $otherKey = (new Checkpointer($this->keys, new InMemoryCheckpointStore(), new FixedClock(), 'vault://audit/other'))->checkpoint($this->stream, $this->log);
        self::assertSame(['checkpoint_signature_invalid'], $this->verify($records, ['signing_key_ref' => self::KEY] + $otherKey));
        self::assertSame(['checkpoint_signature_invalid'], $this->verify($records, ['immutable_copy_ref' => 'elsewhere'] + $cp));
        self::assertSame(['checkpoint_signature_invalid'], $this->verify($records, ['signature' => 'not+base64url/'] + $cp));
        self::assertSame(['unsupported_algorithm'], $this->verify($records, ['algorithm' => 'none'] + $cp));
    }

    public function testCheckpointsAreWriteOnceAndKeysComeFromTheVault(): void
    {
        $this->checkpointer->checkpoint($this->stream, $this->log);
        try {
            $this->checkpointer->checkpoint($this->stream, $this->log);
            self::fail('Overwrote a checkpoint.');
        } catch (\RuntimeException $e) {
            self::assertNotInstanceOf(\PHPUnit\Framework\AssertionFailedError::class, $e, 'fail() is a RuntimeException too');
        }
        $this->expectException(\InvalidArgumentException::class);
        new Checkpointer($this->keys, $this->store, new FixedClock(), '/etc/silokit/signing.key');
    }
}
