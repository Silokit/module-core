<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Module\ModuleScanResult;
use SiloKit\Contracts\Module\ModuleSecurityScan;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Module\Artifact;
use SiloKit\Core\Module\ArtifactSource;
use SiloKit\Core\Module\InstallationStore;
use SiloKit\Core\Module\Installer;
use SiloKit\Core\Module\ModuleManifest;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Module\ReleaseKeys;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\StoredPolicy;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;
use SiloKit\Core\Tests\Doubles\InMemoryAuditLog;
use SiloKit\Core\Tests\Doubles\InMemoryPolicyStore;

/** Spec 5.5, 14.4 "incompatible modules are rejected": every install guard, each failing alone. */
final class InstallerTest extends TestCase implements ArtifactSource, ReleaseKeys, ModuleSecurityScan, InstallationStore
{
    private const SOURCE = 'https://github.com/Silokit/module-stokvel';

    private string $dir;
    private string $keypair;
    private InMemoryPolicyStore $policies;
    private InMemoryAuditLog $audit;
    /** @var array<string, mixed> */
    public array $provenance = [];
    /** @var array<string, mixed> */
    public array $manifest = [];
    public bool $scanPasses = true;
    public bool $fetchFails = false;
    /** @var list<string> status history */
    public array $history = [];
    /** @var list<EventEnvelope> */
    public array $events = [];

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/silokit-inst-' . bin2hex(random_bytes(5));
        mkdir("{$this->dir}/src", 0700, true);
        file_put_contents("{$this->dir}/stokvel-1.0.0.tar", 'release bytes');
        $this->keypair = sodium_crypto_sign_keypair();
        $this->manifest = self::manifest('stokvel', '1.0.0');
        $this->provenance = $this->sign([
            'name' => 'stokvel', 'version' => '1.0.0', 'source_repository' => self::SOURCE, 'source_commit' => str_repeat('a', 40),
            'artifact_digest' => 'sha256:' . hash('sha256', 'release bytes'), 'signing_key_id' => 'release-2026', 'reviewed_by' => ['reviewer-a'],
            'security_scan' => ['result' => 'passed', 'scanned_at' => '2026-12-01T09:00:00Z', 'report_ref' => 'scan-1'],
        ]);
        $this->policies = new InMemoryPolicyStore();
        $this->policies->active['SILO-PLATFORM'] = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0',
            'silo_id' => 'SILO-PLATFORM', 'rules' => [['rule_id' => 'ops', 'effect' => 'ALLOW', 'roles' => ['platform_operator'], 'actions' => ['INSTALL_MODULE'], 'resource_types' => ['module']]]]);
        $this->audit = new InMemoryAuditLog();
    }

    protected function tearDown(): void
    {
        exec('rm -r ' . escapeshellarg($this->dir));
    }

    private static function manifest(string $name, string $version, string $core = '^0.1', array $deps = []): array
    {
        return ['name' => $name, 'version' => $version, 'class' => 'domain_template', 'contracts_version' => '^0.2', 'core_constraint' => $core,
            'dependencies' => $deps, 'capabilities' => [['id' => "{$name}.x", 'extension_contract' => 'X', 'extension_contract_version' => '1.0.0']],
            'permissions' => ['database' => 'via_core_repositories', 'network_hosts' => [], 'secrets' => [], 'actions' => []],
            'events' => ['publishes' => [], 'subscribes' => []], 'owner' => 'x', 'isolation' => 'in_process_trusted'];
    }

    private function sign(array $p): array
    {
        unset($p['signature']);
        $sig = sodium_crypto_sign_detached(CanonicalJson::encode($p), sodium_crypto_sign_secretkey($this->keypair));

        return $p + ['signature' => rtrim(strtr(base64_encode($sig), '+/', '-_'), '=')];
    }

    private function install(array $request = ['name' => 'stokvel', 'version' => '1.0.0'], ?Registry $current = null, array $roles = ['platform_operator']): array
    {
        $installer = new Installer(new Authorizer(new StoredPolicy($this->policies), new AuditRecorder($this->audit, new FixedClock())),
            new AuditRecorder($this->audit, new FixedClock()), $this, $this, $this, $this, $current ?? new Registry([], '0.1.0', '0.2.0'),
            [self::SOURCE], new FixedClock(), '0.1.0', '0.2.0');

        return $installer->install(Contexts::persona($roles, 'SILO-PLATFORM'), $request, Scope::hub());
    }

    // --- ports ---
    public function fetch(string $name, string $version): Artifact
    {
        if ($this->fetchFails) {
            throw new \RuntimeException('registry unreachable');
        }

        return new Artifact("{$this->dir}/stokvel-1.0.0.tar", "{$this->dir}/src", $this->provenance, $this->manifest);
    }

    public function publicKey(string $signingKeyId): ?string
    {
        return $signingKeyId === 'release-2026' ? sodium_crypto_sign_publickey($this->keypair) : null;
    }

    public function scan(string $name, string $version, string $sourceDirectory): ModuleScanResult
    {
        return new ModuleScanResult($this->scanPasses, [], 'scan');
    }

    public function save(array $installation, ?EventEnvelope $event = null): void
    {
        $this->history[] = $installation['status'];
        if ($event !== null) {
            $this->events[] = $event;
        }
    }

    private function rejected(ErrorCode $code): void
    {
        $r = $this->install();
        self::assertSame(['rejected', $code->value], [$r['status'], $r['rejection_code']]);
        self::assertSame(['requested', 'validating', 'rejected'], $this->history);
        self::assertSame([], $this->events, 'no ModuleInstalled for a rejection');
    }

    // --- tests ---
    public function testATrustedCompatibleScannedReleaseIsInstalled(): void
    {
        $r = $this->install();
        self::assertSame(['installed', null, 'sha256:' . hash('sha256', 'release bytes')], [$r['status'], $r['rejection_code'], $r['artifact_digest']]);
        self::assertSame(['requested', 'validating', 'installed'], $this->history);
        self::assertSame(['ModuleInstalled', '1.0.0'], [$this->events[0]->type, $this->events[0]->data['version']]);
    }

    public function testOnlyExactVersionsFromAuthorizedOperators(): void
    {
        foreach ([['name' => 'stokvel', 'version' => '^1.0'], ['name' => 'stokvel', 'version' => '1.0'], ['name' => 'Stokvel', 'version' => '1.0.0'], ['name' => 'stokvel']] as $bad) {
            try {
                $this->install($bad);
                self::fail('Accepted ' . json_encode($bad));
            } catch (SiloKitException $e) {
                self::assertSame(ErrorCode::ValidationFailed, $e->errorCode);
            }
        }
        try {
            $this->install(roles: ['buyer']);
            self::fail('A buyer installed a module.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::PolicyDenied, $e->errorCode);
        }
        self::assertSame([], $this->history);
    }

    public function testATamperedArchiveIsUntrusted(): void
    {
        file_put_contents("{$this->dir}/stokvel-1.0.0.tar", 'release bytes + backdoor');
        $this->rejected(ErrorCode::ModuleUntrusted);
    }

    public function testProvenanceEditedAfterSigningIsUntrusted(): void
    {
        $this->provenance['reviewed_by'] = ['nobody-checked'];
        $this->rejected(ErrorCode::ModuleUntrusted);
    }

    public function testAnUnknownSigningKeyIsUntrusted(): void
    {
        $this->provenance = $this->sign(['signing_key_id' => 'attacker-key'] + $this->provenance);
        $this->rejected(ErrorCode::ModuleUntrusted);
    }

    public function testAnUnapprovedSourceIsUntrusted(): void
    {
        $this->provenance = $this->sign(['source_repository' => 'https://github.com/someone/fork'] + $this->provenance);
        $this->rejected(ErrorCode::ModuleUntrusted);
    }

    public function testOurScanDecidesAndAFailedClaimAlsoRejects(): void
    {
        $this->scanPasses = false;
        $this->rejected(ErrorCode::ModuleUntrusted);
    }

    public function testAProvenanceClaimingAFailedScanIsRejectedEvenIfOursPasses(): void
    {
        $this->provenance = $this->sign(['security_scan' => ['result' => 'failed', 'scanned_at' => '2026-12-01T09:00:00Z', 'report_ref' => 's']] + $this->provenance);
        $this->rejected(ErrorCode::ModuleUntrusted);
    }

    public function testVersionMismatchesAreIncompatible(): void
    {
        $this->manifest = self::manifest('stokvel', '1.0.1');
        $this->rejected(ErrorCode::ModuleIncompatible);
    }

    public function testIncompatibleCoreOrMissingDependencyIsIncompatible(): void
    {
        $this->manifest = self::manifest('stokvel', '1.0.0', '^2.0');
        $this->rejected(ErrorCode::ModuleIncompatible);
        $this->history = [];
        $this->manifest = self::manifest('stokvel', '1.0.0', '^0.1', [['name' => 'ecommerce', 'constraint' => '^1.0']]);
        $this->rejected(ErrorCode::ModuleIncompatible);
    }

    public function testAnUnfetchableArtifactIsUntrusted(): void
    {
        $this->fetchFails = true;
        $this->rejected(ErrorCode::ModuleUntrusted);
    }
}
