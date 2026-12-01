<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

use SiloKit\Contracts\Audit\AuditChain;

/**
 * Verifies a stream against a signed checkpoint: the signature must be valid for the referenced key,
 * and the chain must be intact and contain the checkpointed head. This is what reveals a removed tail
 * (spec 2.6, contracts audit.chain).
 */
final class CheckpointVerifier
{
    public function __construct(private readonly SigningKeys $keys)
    {
    }

    /**
     * @param list<array<string, mixed>> $records the stream from sequence 1, decoded with objects kept as objects
     * @param array<string, mixed> $checkpoint
     * @return list<string> problems; empty means verified
     */
    public function verify(array $records, array $checkpoint): array
    {
        if (($checkpoint['algorithm'] ?? null) !== Checkpointer::ALGORITHM) {
            return ['unsupported_algorithm'];
        }
        $problems = [];
        $signature = Checkpointer::decode((string) ($checkpoint['signature'] ?? ''));
        try {
            $key = $this->keys->publicKey((string) ($checkpoint['signing_key_ref'] ?? ''));
            $valid = $signature !== false && \strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES
                && sodium_crypto_sign_verify_detached($signature, Checkpointer::payload($checkpoint), $key);
        } catch (\Throwable) {
            $valid = false;
        }
        if (!$valid) {
            $problems[] = 'checkpoint_signature_invalid';
        }
        $head = ['sequence' => (string) ($checkpoint['sequence'] ?? ''), 'head_hash' => (string) ($checkpoint['head_hash'] ?? '')];
        if (!AuditChain::verify($records, $head)) {
            $problems[] = 'chain_does_not_reach_checkpoint';
        }

        return $problems;
    }
}
