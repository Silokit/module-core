<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Module\ModuleNotInstalled;
use SiloKit\Core\Http\ErrorResponder;
use SiloKit\Core\Http\RequestHeaders;

final class HttpConventionsTest extends TestCase
{
    public function testHeadersAreCaseInsensitiveAndIdsArePropagatedOrGenerated(): void
    {
        $h = RequestHeaders::parse(['x-request-id' => 'req_01J00000000000000000000001', 'X-SILO-ID' => 'SILO-MY-FAKA-ZA',
            'Idempotency-Key' => 'order-key-0000001'], mutation: true);
        self::assertSame('req_01J00000000000000000000001', $h->requestId->value);
        self::assertSame(IdType::Correlation, $h->correlationId->type, 'generated when absent');
        self::assertSame('SILO-MY-FAKA-ZA', $h->siloHint);
        self::assertSame('order-key-0000001', $h->idempotencyKey->value);
        self::assertNull(RequestHeaders::parse([], mutation: false)->idempotencyKey);
    }

    public function testMalformedHeadersAreRejectedNotReplaced(): void
    {
        foreach ([
            [['X-Request-Id' => 'abc'], false, ErrorCode::ValidationFailed],
            [['X-Correlation-Id' => 'req_01J00000000000000000000001'], false, ErrorCode::ValidationFailed],
            [['X-Request-Id' => ['req_01J00000000000000000000001', 'req_01J00000000000000000000002']], false, ErrorCode::ValidationFailed],
            [[], true, ErrorCode::IdempotencyKeyRequired],
            [['Idempotency-Key' => 'too-short'], true, ErrorCode::ValidationFailed],
        ] as [$headers, $mutation, $code]) {
            try {
                RequestHeaders::parse($headers, $mutation);
                self::fail('Accepted ' . json_encode($headers));
            } catch (ContractViolation $e) {
                self::assertSame($code, $e->errorCode);
            }
        }
        // X-Silo-Id is a hint: any string passes through for the resolver to deny.
        self::assertSame('anything', RequestHeaders::parse(['X-Silo-Id' => 'anything'], false)->siloHint);
    }

    public function testErrorsNeverLeakInternalsAndKeepTheRequestIds(): void
    {
        $logged = [];
        $responder = new ErrorResponder(function (\Throwable $e, Id $id) use (&$logged): void { $logged[] = $e->getMessage(); });
        $req = Id::generate(IdType::Request);
        $cor = Id::generate(IdType::Correlation);

        $r = $responder->respond(new \PDOException('SQLSTATE[08006] host=db password=hunter2'), $req, $cor);
        self::assertSame(500, $r['status']);
        self::assertSame('application/problem+json', $r['headers']['Content-Type']);
        self::assertSame($req->value, $r['body']['request_id']);
        self::assertStringNotContainsString('hunter2', json_encode($r));
        self::assertSame(['SQLSTATE[08006] host=db password=hunter2'], $logged, 'operators still see it');

        $r = $responder->respond(new SiloKitException(ErrorCode::AuditUnavailable), $req, $cor);
        self::assertSame([503, '1'], [$r['status'], $r['headers']['Retry-After']]);
        self::assertSame(500, $responder->respond(ModuleNotInstalled::named('gigs'), $req, $cor)['status']);
        self::assertSame(403, $responder->respond(new SiloKitException(ErrorCode::SiloAccessDenied), $req, $cor)['status']);

        [$r1, $c1] = RequestHeaders::idsForError(['X-Request-Id' => 'garbage', 'X-Correlation-Id' => $cor->value]);
        self::assertSame(IdType::Request, $r1->type);
        self::assertSame($cor->value, $c1->value);
    }
}
