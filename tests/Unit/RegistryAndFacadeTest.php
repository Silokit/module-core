<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Module\ModuleNotInstalled;
use SiloKit\Core\Module\ModuleManifest;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\SiloKit;

final class RegistryAndFacadeTest extends TestCase
{
    /** @param array<string, string> $deps */
    private static function manifest(string $name, string $version = '1.0.0', string $class = 'optional', array $deps = [], string $core = '^0.1', string $contracts = '^0.2'): ModuleManifest
    {
        return ModuleManifest::fromContract([
            'name' => $name, 'version' => $version, 'class' => $class, 'contracts_version' => $contracts, 'core_constraint' => $core,
            'dependencies' => array_map(static fn (string $n, string $c): array => ['name' => $n, 'constraint' => $c], array_keys($deps), $deps),
            'capabilities' => [['id' => "{$name}.main", 'extension_contract' => 'X', 'extension_contract_version' => '1.0.0']],
            'permissions' => ['database' => 'none', 'network_hosts' => [], 'secrets' => [], 'actions' => []],
            'events' => ['publishes' => [], 'subscribes' => []], 'owner' => 'test', 'isolation' => 'in_process_trusted',
        ]);
    }

    /** @param list<array{manifest: ModuleManifest, extension?: ?Extension}> $installed */
    private static function registry(array $installed, bool $money = false, array $mandatory = []): Registry
    {
        return new Registry($installed, '0.1.0', '0.2.0', $money, $mandatory);
    }

    private static function expectCode(ErrorCode $code, callable $fn): void
    {
        try {
            $fn();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());
        }
    }

    public function testIncompatibleSetsNeverBoot(): void
    {
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([['manifest' => self::manifest('domain', core: '^2.0')]]));
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([['manifest' => self::manifest('domain', contracts: '^1.0')]]));
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([['manifest' => self::manifest('stokvel', deps: ['ecommerce' => '^1.0'])]]));
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([
            ['manifest' => self::manifest('ecommerce', '0.9.0', 'mandatory_when_money_enabled')],
            ['manifest' => self::manifest('stokvel', deps: ['ecommerce' => '^1.0'])],
        ]));
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([
            ['manifest' => self::manifest('aa', deps: ['bb' => '*'])],
            ['manifest' => self::manifest('bb', deps: ['cc' => '*'])],
            ['manifest' => self::manifest('cc', deps: ['aa' => '*'])],
        ]));
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([['manifest' => self::manifest('domain')], ['manifest' => self::manifest('domain')]]));
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([['manifest' => self::manifest('domain', core: 'not a constraint')]]));
    }

    public function testMandatoryAndMoneyEnforcement(): void
    {
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([], mandatory: ['security']));
        self::expectCode(ErrorCode::FinancialEnforcementUnavailable, fn () => self::registry([['manifest' => self::manifest('domain')]], money: true));
        $ok = self::registry([['manifest' => self::manifest('security', class: 'mandatory_foundation')], ['manifest' => self::manifest('ecommerce', class: 'mandatory_when_money_enabled')]], true, ['security']);
        self::assertSame(['security', 'ecommerce'], $ok->installed());
    }

    public function testFacadeAliasIsTheExtensionAndNeverAutoInstalls(): void
    {
        $domain = new class implements Extension {
            public static function name(): string
            {
                return 'domain';
            }
        };
        $kit = new SiloKit('SILO-MY-FAKA-ZA', self::registry([['manifest' => self::manifest('domain'), 'extension' => $domain]]));

        self::assertSame($domain, $kit->extension('domain'));
        self::assertSame($kit->extension('domain'), $kit->domain);
        self::assertTrue(isset($kit->domain));
        self::assertFalse(isset($kit->gigs));
        self::assertSame('SILO-MY-FAKA-ZA', (string) $kit->requestedSiloId);

        $this->expectException(ModuleNotInstalled::class);
        $kit->gigs;
    }

    public function testExtensionMustReportItsModuleName(): void
    {
        $wrong = new class implements Extension {
            public static function name(): string
            {
                return 'payments';
            }
        };
        self::expectCode(ErrorCode::ModuleIncompatible, fn () => self::registry([['manifest' => self::manifest('domain'), 'extension' => $wrong]]));
    }

    public function testFacadeRejectsInvalidSiloAndWrites(): void
    {
        $kit = new SiloKit('SILO-MY-FAKA-ZA', self::registry([]));
        try {
            $kit->domain = 'x';
            self::fail('Facade must be read-only.');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
        $this->expectException(\SiloKit\Contracts\Error\ContractViolation::class);
        new SiloKit('silo-lowercase', self::registry([]));
    }
}
