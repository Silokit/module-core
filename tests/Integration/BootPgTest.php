<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\SecurityExtension;
use SiloKit\Core\Boot\Boot;
use SiloKit\Core\Database\Migrator;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Ecommerce\EcommerceModule;
use SiloKit\Security\SecurityModule;

/**
 * D36: an application boots from silokit.yaml and Composer's installed packages, with no hand-wiring,
 * and gets its modules through the facade.
 */
final class BootPgTest extends PgTestCase
{
    private const PLATFORM = 'SILO-PLATFORM';
    private const SHOP = 'SILO-BOOT-SHOP';

    private static FixedClock $clock;
    private string $project;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $hub = self::connect(self::withDb($dsn, self::$hubDb));
        $modules = \dirname(__DIR__, 2) . '/vendor/silokit';
        (new Migrator())->migrate($hub, "{$modules}/module-security/database/migrations/hub", 'module:security');
        (new Migrator())->migrate(self::$admin, "{$modules}/module-ecommerce/database/migrations/silo", 'module:ecommerce');
        foreach ([$hub, self::$admin] as $pdo) {
            $pdo->exec('GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO ' . self::$appRole);
        }
        foreach ([self::PLATFORM => 'platform', self::SHOP => 'tenant'] as $silo => $kind) {
            $hub->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES ('{$silo}', '{$kind}', 'active', 'ZA', 'Africa/Johannesburg', 'pl-main')");
        }
        $id = (string) Id::generate(IdType::Policy);
        self::$admin->prepare("INSERT INTO silokit_policy_documents (silo_id, policy_id, version, document, active) VALUES (?, ?, '1.0.0', ?::jsonb, true)")
            ->execute([self::SHOP, $id, json_encode(['policy_id' => $id, 'version' => '1.0.0', 'silo_id' => self::SHOP, 'rules' => [
                ['rule_id' => 'seller', 'effect' => 'ALLOW', 'roles' => ['seller'], 'actions' => ['CREATE'], 'resource_types' => ['product']]]], JSON_THROW_ON_ERROR)]);
        self::$clock = new FixedClock(new \DateTimeImmutable('2026-12-03T09:00:00Z'));
    }

    protected function setUp(): void
    {
        $this->project = sys_get_temp_dir() . '/silokit-boot-' . bin2hex(random_bytes(4));
        mkdir($this->project . '/vendor/composer', 0700, true);
        $vendorComposer = realpath($this->project . '/vendor/composer');
        $packages = [];
        foreach (['module-security', 'module-ecommerce', 'module-core-contracts'] as $dir) {
            $path = realpath(\dirname(__DIR__, 2) . "/vendor/silokit/{$dir}");
            $composer = json_decode((string) file_get_contents("{$path}/composer.json"), true, 64, JSON_THROW_ON_ERROR);
            $packages[] = ['name' => $composer['name'], 'extra' => $composer['extra'] ?? [], 'install-path' => self::relative($vendorComposer, $path)];
        }
        file_put_contents($this->project . '/vendor/composer/installed.json', json_encode(['packages' => $packages], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }

    private static function relative(string $from, string $to): string
    {
        $a = explode('/', trim(str_replace('\\', '/', $from), '/')); // realpath() gives backslashes on Windows
        $b = explode('/', trim(str_replace('\\', '/', $to), '/'));
        while ($a !== [] && $b !== [] && $a[0] === $b[0]) {
            array_shift($a);
            array_shift($b);
        }

        return str_repeat('../', \count($a)) . implode('/', $b);
    }

    /** @param array<string, string> $modules */
    private function yaml(array $modules, string $environment = 'development', string $mode = 'puppy'): void
    {
        $lines = ["contracts_version: 0.2.0", "application:", "  name: Boot Shop", "  source_directory: src/BootShop", "real_money: false",
            "security_mode: {$mode}", "environment: {$environment}", 'modules:'];
        foreach ($modules as $name => $version) {
            $lines[] = "  - name: {$name}";
            $lines[] = "    version: {$version}";
        }
        file_put_contents($this->project . '/silokit.yaml', implode("\n", $lines) . "\n");
    }

    private function runtime(): array
    {
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $app = ['username' => self::$appRole, 'password' => self::$appPassword];

        return ['database' => ['connections' => ['hub' => ['dsn' => self::withDb($dsn, self::$hubDb)] + $app, 'silo_main' => ['dsn' => self::withDb($dsn, self::$siloDb)] + $app],
            'hub_connection' => 'hub', 'placements' => ['pl-main' => 'silo_main']],
            'platform_silo' => self::PLATFORM,
            'modules' => ['security' => ['sniffer_principal_id' => Id::generate(IdType::ServicePrincipal)->value], 'ecommerce' => ['webhook_secrets' => []]]];
    }

    private static function code(callable $fn): ?string
    {
        try {
            $fn();
        } catch (SiloKitException $e) {
            return $e->errorCode->value . ': ' . $e->getMessage();
        }

        return null;
    }

    public function testAnApplicationGetsItsModulesThroughTheFacadeWithNoHandWiring(): void
    {
        $this->yaml(['ecommerce' => '0.1.0', 'security' => '0.1.0']);
        $kit = Boot::application($this->project, $this->runtime(), self::$clock)->facade(self::SHOP);
        self::assertSame(['security', 'ecommerce'], $kit->modules()->installed(), 'security boots first: ecommerce needs its freeze checks');
        self::assertInstanceOf(SecurityExtension::class, $kit->extension('security'));
        $shop = $kit->extension('ecommerce');
        self::assertInstanceOf(EcommerceModule::class, $shop);
        self::assertTrue(isset($kit->ecommerce));
        self::assertSame($shop, $kit->ecommerce, 'the v12 alias (D6)');

        $seller = self::context(self::SHOP, ['seller']);
        $product = $shop->work->run($seller, fn (WorkTransaction $tx) => $shop->orders->createProduct($tx, $seller, 'Vetkoek box', Money::of(4500, 'ZAR')));
        self::assertStringStartsWith('prd_', $product['product_id']);
        self::assertStringStartsWith('POLICY_DENIED', (string) self::code(fn () => $shop->work->run(self::context(self::SHOP, ['buyer']),
            fn (WorkTransaction $tx) => $shop->orders->createProduct($tx, self::context(self::SHOP, ['buyer']), 'Not mine', Money::of(1, 'ZAR')))), 'stored Policy applies');
        self::assertInstanceOf(SecurityModule::class, $kit->security);
    }

    public function testBootRefusesWhatSilokitYamlAndTheInstalledPackagesDisagreeOn(): void
    {
        $this->yaml(['ecommerce' => '0.1.0', 'domain' => '0.1.0']);
        self::assertStringContainsString("names 'domain', which is not installed", (string) self::code(fn () => Boot::application($this->project, $this->runtime(), self::$clock)));
        $this->yaml(['ecommerce' => '0.2.0']);
        self::assertStringContainsString('pins ecommerce 0.2.0, but 0.1.0 is installed', (string) self::code(fn () => Boot::application($this->project, $this->runtime(), self::$clock)));
        $this->yaml(['ecommerce' => '0.1.0'], 'production', 'guard_dog');
        self::assertStringStartsWith('MODULE_INCOMPATIBLE', (string) self::code(fn () => Boot::application($this->project, $this->runtime(), self::$clock)),
            'production needs the security module');

        $installed = json_decode((string) file_get_contents($this->project . '/vendor/composer/installed.json'), true);
        $installed['packages'][0]['install-path'] = '../../nowhere';
        file_put_contents($this->project . '/vendor/composer/installed.json', json_encode($installed));
        $this->yaml(['security' => '0.1.0']);
        self::assertStringContainsString('has no silokit-module.json', (string) self::code(fn () => Boot::application($this->project, $this->runtime(), self::$clock)));
    }
}
