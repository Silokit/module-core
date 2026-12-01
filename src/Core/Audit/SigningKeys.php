<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

/**
 * Ed25519 keys by vault reference (vault://…). Secret keys stay in the signing service's process
 * memory only; never log, audit or return them.
 */
interface SigningKeys
{
    /** @return string 64-byte libsodium Ed25519 secret key */
    public function secretKey(string $keyRef): string;

    /** @return string 32-byte Ed25519 public key */
    public function publicKey(string $keyRef): string;
}
