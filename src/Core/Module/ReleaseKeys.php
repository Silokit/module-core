<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

/** Trusted release-signing keys (Ed25519 public keys) by signing_key_id. Unknown ids are untrusted. */
interface ReleaseKeys
{
    public function publicKey(string $signingKeyId): ?string;
}
