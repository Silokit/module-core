<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

/**
 * Ed25519 keys from a local key directory, for self-hosted installs without a vault service.
 * vault://audit/checkpoint maps to <dir>/audit/checkpoint.sk (64-byte secret key, base64) and
 * <dir>/audit/checkpoint.pk (32-byte public key, base64). Secret key files must be readable by their
 * owner only (0600 or stricter); anything looser is refused. Keep the directory outside the web root
 * and off the audit database's machine.
 */
final class FileSigningKeys implements SigningKeys
{
    public function __construct(private readonly string $directory)
    {
    }

    /** Creates a new key pair for $keyRef. Refuses to overwrite an existing key. */
    public function generate(string $keyRef): void
    {
        $base = $this->path($keyRef);
        if (is_file("{$base}.sk") || is_file("{$base}.pk")) {
            throw new \RuntimeException("A key already exists for {$keyRef}.");
        }
        if (!is_dir(\dirname($base)) && !mkdir(\dirname($base), 0700, true)) {
            throw new \RuntimeException('Cannot create the key directory.');
        }
        $pair = sodium_crypto_sign_keypair();
        $umask = umask(0077);
        try {
            self::writeOnce("{$base}.sk", base64_encode(sodium_crypto_sign_secretkey($pair)), 0600);
            self::writeOnce("{$base}.pk", base64_encode(sodium_crypto_sign_publickey($pair)), 0644);
        } finally {
            umask($umask);
            sodium_memzero($pair);
        }
    }

    public function secretKey(string $keyRef): string
    {
        $file = $this->path($keyRef) . '.sk';
        clearstatcache(true, $file);
        $perms = @fileperms($file);
        if ($perms === false) {
            throw new \RuntimeException("No secret key for {$keyRef}.");
        }
        if (($perms & 0077) !== 0) {
            throw new \RuntimeException("Secret key for {$keyRef} is readable by others; set it to 0600.");
        }

        return self::read($file, SODIUM_CRYPTO_SIGN_SECRETKEYBYTES, $keyRef);
    }

    public function publicKey(string $keyRef): string
    {
        return self::read($this->path($keyRef) . '.pk', SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES, $keyRef);
    }

    private function path(string $keyRef): string
    {
        if (preg_match('#^vault://([A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*)$#D', $keyRef, $m) !== 1) {
            throw new \InvalidArgumentException('Key references look like vault://name/part (no dots or "..").');
        }

        return rtrim($this->directory, '/') . '/' . $m[1];
    }

    private static function read(string $file, int $bytes, string $keyRef): string
    {
        $text = @file_get_contents($file);
        $key = $text === false ? false : base64_decode(trim($text), true);
        if ($key === false || \strlen($key) !== $bytes) {
            throw new \RuntimeException("Key for {$keyRef} is missing or malformed.");
        }

        return $key;
    }

    private static function writeOnce(string $file, string $content, int $mode): void
    {
        $h = @fopen($file, 'x');
        if ($h === false || fwrite($h, $content . "\n") === false || !fclose($h) || !chmod($file, $mode)) {
            throw new \RuntimeException('Cannot write key file.');
        }
    }
}
