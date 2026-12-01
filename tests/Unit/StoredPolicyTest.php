<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyStore;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Tests\Contexts;

final class StoredPolicyTest extends TestCase
{
    public function testAPolicyStoreOutageDeniesNeverAllows(): void
    {
        $broken = new class implements PolicyStore {
            public function activeFor(SiloContext $context): ?PolicyDocument
            {
                throw new \RuntimeException('database unavailable');
            }
        };
        $decision = (new StoredPolicy($broken))->decide(new PolicyRequest(Contexts::persona(['admin']), 'REFUND', 'escrow', null));
        self::assertFalse($decision->allowed());
        self::assertSame('policy_unavailable', $decision->reason);
    }
}
