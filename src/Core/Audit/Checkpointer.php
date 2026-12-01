<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Time\Clock;

/**
 * Signs the current head of an audit stream (contracts audit/checkpoint) and stores it independently.
 * The signature covers the RFC 8785 form of the checkpoint without "signature", so stream, sequence,
 * head hash, time, key reference, algorithm and storage location are all bound by it.
 */
final class Checkpointer
{
    public const ALGORITHM = 'ed25519';

    public function __construct(
        private readonly SigningKeys $keys,
        private readonly CheckpointStore $store,
        private readonly Clock $clock,
        private readonly string $keyRef,
    ) {
        if (preg_match('#^vault://[A-Za-z0-9/_.-]+$#D', $keyRef) !== 1) {
            throw new \InvalidArgumentException('Signing keys are referenced from the vault (vault://…).');
        }
    }

    /** @return array<string, mixed>|null the stored checkpoint, or null for an empty stream */
    public function checkpoint(Scope $stream, AuditLog $log): ?array
    {
        $head = $log->head($stream);
        if ($head === null) {
            return null;
        }
        $checkpoint = [
            'stream' => $stream->toContract(),
            'sequence' => $head['sequence'],
            'head_hash' => $head['hash'],
            'created_at' => $this->clock->now()->toString(),
            'signing_key_ref' => $this->keyRef,
            'algorithm' => self::ALGORITHM,
            'immutable_copy_ref' => $this->store->locationFor($stream->toContract(), $head['sequence']),
        ];
        $secret = $this->keys->secretKey($this->keyRef);
        try {
            $checkpoint['signature'] = self::encode(sodium_crypto_sign_detached(self::payload($checkpoint), $secret));
        } finally {
            sodium_memzero($secret);
        }
        $this->store->put($checkpoint);

        return $checkpoint;
    }

    /** @param array<string, mixed> $checkpoint */
    public static function payload(array $checkpoint): string
    {
        unset($checkpoint['signature']);

        return CanonicalJson::encode($checkpoint);
    }

    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function decode(string $text): string|false
    {
        return preg_match('/^[A-Za-z0-9_-]+$/D', $text) === 1 ? base64_decode(strtr($text, '-_', '+/'), true) : false;
    }
}
