<?php

declare(strict_types=1);

namespace SiloKit\Core\Http;

use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\IdempotencyKey;

/**
 * The contract request headers (openapi/v1 components.parameters), framework-neutral.
 * X-Request-Id / X-Correlation-Id: validated when present, generated when absent; a malformed value
 * is rejected, never silently replaced. X-Silo-Id: kept raw as a routing hint for the resolver,
 * never proof of anything. Idempotency-Key: required on mutations.
 */
final class RequestHeaders
{
    private function __construct(
        public readonly Id $requestId,
        public readonly Id $correlationId,
        public readonly ?string $siloHint,
        public readonly ?IdempotencyKey $idempotencyKey,
    ) {
    }

    /**
     * @param array<string, string|list<string>> $headers as received; names are case-insensitive
     * @throws ContractViolation VALIDATION_FAILED, IDEMPOTENCY_KEY_REQUIRED
     */
    public static function parse(array $headers, bool $mutation): self
    {
        $h = [];
        foreach ($headers as $name => $value) {
            $values = (array) $value;
            if (\count($values) !== 1) {
                throw ContractViolation::validation("Header {$name} must appear once.");
            }
            $h[strtolower((string) $name)] = trim((string) $values[0]);
        }

        return new self(
            self::id($h['x-request-id'] ?? null, IdType::Request, 'X-Request-Id'),
            self::id($h['x-correlation-id'] ?? null, IdType::Correlation, 'X-Correlation-Id'),
            ($h['x-silo-id'] ?? '') === '' ? null : $h['x-silo-id'],
            $mutation ? IdempotencyKey::of($h['idempotency-key'] ?? null) : null,
        );
    }

    /**
     * Best-effort ids for an error response when parse() itself failed.
     *
     * @param array<string, string|list<string>> $headers
     * @return array{0: Id, 1: Id}
     */
    public static function idsForError(array $headers): array
    {
        $h = array_change_key_case(array_map(static fn ($v): string => trim((string) (((array) $v)[0] ?? '')), $headers));
        $pick = static function (?string $v, IdType $t): Id {
            try {
                return $v === null || $v === '' ? Id::generate($t) : Id::of($t, $v);
            } catch (ContractViolation) {
                return Id::generate($t);
            }
        };

        return [$pick($h['x-request-id'] ?? null, IdType::Request), $pick($h['x-correlation-id'] ?? null, IdType::Correlation)];
    }

    private static function id(?string $value, IdType $type, string $header): Id
    {
        if ($value === null || $value === '') {
            return Id::generate($type);
        }
        try {
            return Id::of($type, $value);
        } catch (ContractViolation) {
            throw ContractViolation::validation("{$header} is malformed.");
        }
    }
}
