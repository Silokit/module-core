<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Doubles;

use SiloKit\Core\Audit\SigningKeys;

/** Generated Ed25519 keys per reference; a stand-in for the vault. */
final class TestSigningKeys implements SigningKeys
{
    /** @var array<string, string> ref => keypair */
    private array $pairs = [];

    public function secretKey(string $keyRef): string
    {
        return sodium_crypto_sign_secretkey($this->pair($keyRef));
    }

    public function publicKey(string $keyRef): string
    {
        return sodium_crypto_sign_publickey($this->pair($keyRef));
    }

    private function pair(string $ref): string
    {
        return $this->pairs[$ref] ??= sodium_crypto_sign_keypair();
    }
}
