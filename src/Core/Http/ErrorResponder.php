<?php

declare(strict_types=1);

namespace SiloKit\Core\Http;

use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\ProblemDetails;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Module\ModuleNotInstalled;

/**
 * Turns any failure into {status, headers, body}. Unknown failures are INTERNAL_ERROR with no
 * detail; the full exception goes only to the operator log callback, never to the client.
 */
final class ErrorResponder
{
    /** @param (callable(\Throwable, Id): void)|null $log operator logging; must apply never-log rules */
    public function __construct(private readonly mixed $log = null)
    {
    }

    /** @return array{status: int, headers: array<string, string>, body: array<string, mixed>} */
    public function respond(\Throwable $error, Id $requestId, Id $correlationId): array
    {
        if ($error instanceof ModuleNotInstalled) {
            // A programming or deployment error, not a client error.
            $error = new SiloKitException(ErrorCode::InternalError, '', $error);
        }
        $known = $error instanceof SiloKitException && $error->errorCode !== ErrorCode::InternalError;
        if (!$known && $this->log !== null) {
            ($this->log)($error, $requestId);
        }
        $body = ProblemDetails::for($error, $requestId, $correlationId);

        return [
            'status' => $body['status'],
            'headers' => [
                'Content-Type' => ProblemDetails::CONTENT_TYPE,
                'X-Request-Id' => $requestId->value,
                'X-Correlation-Id' => $correlationId->value,
            ] + ($body['retryable'] ? ['Retry-After' => '1'] : []),
            'body' => $body,
        ];
    }
}
