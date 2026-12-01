<?php

declare(strict_types=1);

namespace SiloKit\Core\Audit;

/**
 * Backstop for contracts `security/never-log.json`: replaces values of forbidden field names, at any
 * depth, with "[REDACTED]". Field names are a backstop only, never proof a value is safe; callers must
 * not pass secrets in the first place.
 */
final class Redactor
{
    public const REDACTED = '[REDACTED]';

    /** forbidden_field_name_patterns from never-log.json 0.1.0 (conformance-tested). */
    public const PATTERNS = [
        '(?i)^pass(word|wd)?$',
        '(?i)secret(?!_ref$)',
        '(?i)^(access|refresh)_token$',
        '(?i)^authorization_header$',
        '(?i)private_key',
        '(?i)^(card_number|pan|cvv|pin)$',
        '(?i)connection_string',
    ];

    public static function redact(mixed $value): mixed
    {
        if (!\is_array($value)) {
            return $value;
        }
        $out = [];
        foreach ($value as $key => $item) {
            $out[$key] = \is_string($key) && self::forbidden($key) ? self::REDACTED : self::redact($item);
        }

        return $out;
    }

    public static function forbidden(string $field): bool
    {
        foreach (self::PATTERNS as $pattern) {
            if (preg_match('/' . str_replace('/', '\/', $pattern) . '/', $field) === 1) {
                return true;
            }
        }

        return false;
    }
}
