<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Lifecycle\Machines;
use SiloKit\Contracts\Module\ModuleSecurityScan;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Core\Lifecycle\Guards;

/**
 * Module installation (spec 5.2, 5.5; contracts module-installation lifecycle). Privileged: INSTALL_MODULE (the contract's action for POST /modules/installations) on
 * "module" under Policy, audited. requested -> validating -> installed | rejected, with every guard
 * checked: pinned_version, signature (provenance signed by a trusted release key, artifact digest
 * computed here), approved_source, compatible and no_cycles (the whole set, with the candidate, must
 * pass the Module Registry) and security_scan_passed (our scan; the provenance's own claim must also
 * say passed but never replaces it).
 */
final class Installer
{
    private const SEMVER = '/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/D';

    /** @param list<string> $approvedSources exact source repository URLs */
    public function __construct(
        private readonly Authorization $authorization,
        private readonly AuditWriter $audit,
        private readonly ArtifactSource $artifacts,
        private readonly ReleaseKeys $releaseKeys,
        private readonly ModuleSecurityScan $scan,
        private readonly InstallationStore $store,
        private readonly Registry $current,
        private readonly array $approvedSources,
        private readonly Clock $clock,
        private readonly string $coreVersion,
        private readonly string $contractsVersion,
    ) {
    }

    /**
     * @param array<string, mixed> $request contracts module/install-request {name, version}
     * @return array<string, mixed> the installation record (installed or rejected)
     */
    public function install(SiloContext $operator, array $request, Scope $scope): array
    {
        $name = $request['name'] ?? null;
        $version = $request['version'] ?? null;
        if (array_keys($request) != ['name', 'version'] && array_keys($request) != ['version', 'name']
            || !\is_string($name) || preg_match('/^[a-z][a-z0-9-]{1,63}$/D', $name) !== 1
            || !\is_string($version) || preg_match(self::SEMVER, $version) !== 1) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'Install an exact version: {"name", "version"}; ranges are not accepted.');
        }
        $decision = $this->authorization->authorize(new PolicyRequest($operator, 'INSTALL_MODULE', 'module', $name, ['version' => $version]), sensitive: true);

        $machine = Machines::get('module-installation');
        $record = [
            'installation_id' => Id::generate(IdType::ModuleInstallation)->value,
            'scope' => $scope->toContract(),
            'name' => $name,
            'pinned_version' => $version,
            'artifact_digest' => 'sha256:' . str_repeat('0', 64), // replaced once computed
            'status' => 'requested',
            'authorization_decision_id' => $decision->decisionId->value,
            'rejection_code' => null,
        ];
        $this->store->save($record);
        Guards::enforce($machine->require('requested', 'validating', 'validate'), ['policy_allow' => true]);
        $record['status'] = 'validating';
        $this->store->save($record);

        [$checks, $artifact] = $this->validate($name, $version);
        if ($artifact !== null) {
            $record['artifact_digest'] = $checks['digest'];
        }
        foreach (['pinned_version', 'signature', 'approved_source', 'compatible', 'no_cycles', 'security_scan_passed'] as $guard) {
            if (($checks[$guard] ?? false) !== true) {
                return $this->reject($operator, $record, $guard, $checks['codes'][$guard] ?? ErrorCode::ModuleUntrusted);
            }
        }
        // Backstop: if the contract ever names a guard not checked above, installation fails.
        Guards::enforce($machine->require('validating', 'installed', 'validated'), array_intersect_key($checks, array_flip(
            ['signature', 'approved_source', 'pinned_version', 'compatible', 'no_cycles', 'security_scan_passed'])));

        $record['status'] = 'installed';
        $this->store->save($record, new EventEnvelope(Id::generate(IdType::Event), 'ModuleInstalled', 1, Scope::hub(), 'module', $name, 1,
            $this->clock->now(), 'module-core', $operator->correlationId, null, $operator->requestId,
            ['installation_id' => $record['installation_id'], 'name' => $name, 'version' => $version]));
        $this->audit->record($operator, 'INSTALL_MODULE', 'module', $name, AuditResult::Success, "{$name}@{$version}", null,
            ['installation_id' => $record['installation_id'], 'artifact_digest' => $record['artifact_digest']]);

        return $record;
    }

    /** @return array{0: array<string, mixed>, 1: ?Artifact} */
    private function validate(string $name, string $version): array
    {
        $codes = ['pinned_version' => ErrorCode::ModuleIncompatible, 'compatible' => ErrorCode::ModuleIncompatible, 'no_cycles' => ErrorCode::ModuleIncompatible];
        try {
            $artifact = $this->artifacts->fetch($name, $version);
        } catch (\Throwable) {
            // Nothing fetched means nothing can be trusted: every guard fails as untrusted.
            return [['codes' => [], 'pinned_version' => false, 'signature' => false], null];
        }
        $p = $artifact->provenance;
        $checks = ['codes' => $codes, 'digest' => is_file($artifact->archivePath) ? 'sha256:' . hash_file('sha256', $artifact->archivePath) : null];

        $checks['pinned_version'] = ($p['name'] ?? null) === $name && ($p['version'] ?? null) === $version
            && ($artifact->manifest['name'] ?? null) === $name && ($artifact->manifest['version'] ?? null) === $version;
        $checks['signature'] = $checks['digest'] !== null && hash_equals((string) ($p['artifact_digest'] ?? ''), $checks['digest']) && $this->signed($p);
        $checks['approved_source'] = \in_array($p['source_repository'] ?? null, $this->approvedSources, true);

        try {
            $candidate = ModuleManifest::fromContract($artifact->manifest);
            $others = array_values(array_filter($this->current->entries(), static fn (array $e): bool => $e['manifest']->name !== $name));
            new Registry([...$others, ['manifest' => $candidate]], $this->coreVersion, $this->contractsVersion);
            $checks['compatible'] = $checks['no_cycles'] = true;
        } catch (\Throwable) {
            $checks['compatible'] = $checks['no_cycles'] = false;
        }

        $claimed = ($p['security_scan']['result'] ?? null) === 'passed';
        $checks['security_scan_passed'] = $claimed && $this->scan->scan($name, $version, $artifact->sourceDirectory)->passed;

        return [$checks, $artifact];
    }

    /** @param array<string, mixed> $p */
    private function signed(array $p): bool
    {
        $key = $this->releaseKeys->publicKey((string) ($p['signing_key_id'] ?? ''));
        $text = (string) ($p['signature'] ?? '');
        $signature = preg_match('/^[A-Za-z0-9_-]+$/D', $text) === 1 ? base64_decode(strtr($text, '-_', '+/'), true) : false;
        if ($key === null || \strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $signature === false || \strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return false;
        }
        unset($p['signature']);
        try {
            return sodium_crypto_sign_verify_detached($signature, CanonicalJson::encode($p), $key);
        } catch (\Throwable) {
            return false;
        }
    }

    /** @param array<string, mixed> $record @return array<string, mixed> */
    private function reject(SiloContext $operator, array $record, string $guard, ErrorCode $code): array
    {
        Machines::get('module-installation')->require('validating', 'rejected', 'validation_failed');
        $record['status'] = 'rejected';
        $record['rejection_code'] = $code->value;
        $this->store->save($record);
        $this->audit->record($operator, 'INSTALL_MODULE', 'module', $record['name'], AuditResult::Denied, "guard_failed:{$guard}");

        return $record;
    }
}
