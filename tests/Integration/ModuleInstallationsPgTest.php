<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Postgres\PgInstallationStore;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Hub migration 0006: installation records follow the contract lifecycle even against direct SQL. */
final class ModuleInstallationsPgTest extends PgTestCase
{
    private static function hubAdmin(): \PDO
    {
        return self::connect(self::withDb((string) getenv('SILOKIT_TEST_PG_DSN'), self::$hubDb));
    }

    private static function record(string $status = 'requested', array $scope = ['type' => 'hub']): array
    {
        return ['installation_id' => Id::generate(IdType::ModuleInstallation)->value, 'scope' => $scope, 'name' => 'stokvel',
            'pinned_version' => '1.0.0', 'artifact_digest' => 'sha256:' . str_repeat('0', 64), 'status' => $status,
            'authorization_decision_id' => Id::generate(IdType::Decision)->value, 'rejection_code' => null];
    }

    private static function event(string $installationId, ?Id $eventId = null): EventEnvelope
    {
        $c = self::context('SILO-PLATFORM', ['platform_operator']);

        return new EventEnvelope($eventId ?? Id::generate(IdType::Event), 'ModuleInstalled', 1, Scope::hub(), 'module', 'stokvel', 1,
            (new FixedClock())->now(), 'module-core', $c->correlationId, null, $c->requestId,
            ['installation_id' => $installationId, 'name' => 'stokvel', 'version' => '1.0.0']);
    }

    public function testInstalledRecordAndItsEventCommitTogether(): void
    {
        $store = new PgInstallationStore(self::appConnections()->get('hub'));
        $r = self::record();
        $store->save($r);
        $store->save(['status' => 'validating'] + $r);
        $r = ['status' => 'installed', 'artifact_digest' => 'sha256:' . hash('sha256', 'release')] + $r;
        $event = self::event($r['installation_id']);
        $store->save($r, $event);

        self::assertEquals($r, $store->find($r['installation_id']));
        $q = self::hubAdmin()->prepare("SELECT event->>'event_type' FROM silokit_hub_outbox WHERE event_id = :id");
        $q->execute(['id' => $event->eventId->value]);
        self::assertSame('ModuleInstalled', $q->fetchColumn());

        // A failing event insert (duplicate event id) rolls the status change back with it.
        $r2 = self::record();
        $store->save($r2);
        $store->save(['status' => 'validating'] + $r2);
        try {
            $store->save(['status' => 'installed'] + $r2, self::event($r2['installation_id'], $event->eventId));
            self::fail('Duplicate event id accepted.');
        } catch (\PDOException) {
            self::assertSame('validating', $store->find($r2['installation_id'])['status']);
        }
    }

    public function testRejectionsCarryACodeAndAreFinal(): void
    {
        $store = new PgInstallationStore(self::appConnections()->get('hub'));
        $r = self::record(scope: ['type' => 'silo', 'silo_id' => 'SILO-SHOP-ZA']);
        $store->save($r);
        $store->save(['status' => 'validating'] + $r);
        $store->save(['status' => 'rejected', 'rejection_code' => 'MODULE_UNTRUSTED'] + $r);
        $found = $store->find($r['installation_id']);
        self::assertSame(['rejected', 'MODULE_UNTRUSTED', ['type' => 'silo', 'silo_id' => 'SILO-SHOP-ZA']], [$found['status'], $found['rejection_code'], $found['scope']]);

        $this->expectException(\PDOException::class);
        $store->save(['status' => 'installed', 'rejection_code' => null] + $r);
    }

    public function testTheDatabaseRefusesEverythingOutsideTheLifecycle(): void
    {
        $store = new PgInstallationStore(self::appConnections()->get('hub'));
        $installed = self::record();
        $store->save($installed);
        $store->save(['status' => 'validating'] + $installed);
        $store->save(['status' => 'installed'] + $installed);
        $id = $installed['installation_id'];
        $fresh = self::record();
        $store->save($fresh);
        $validating = self::record();
        $store->save($validating);
        $store->save(['status' => 'validating'] + $validating);

        $admin = self::hubAdmin(); // even the owner is held to the lifecycle
        $refused = [
            'starts installed' => fn () => $store->save(self::record('installed')),
            'skips validation' => fn () => $store->save(['status' => 'installed'] + $fresh),
            'rejected without code' => fn () => $store->save(['status' => 'rejected'] + $validating),
            'scope with extra keys' => fn () => $store->save(self::record(scope: ['type' => 'hub', 'silo_id' => 'SILO-X'])),
            'renamed' => fn () => $admin->exec("UPDATE silokit_module_installations SET name = 'other' WHERE installation_id = '{$id}'"),
            'version swapped' => fn () => $admin->exec("UPDATE silokit_module_installations SET pinned_version = '9.9.9' WHERE installation_id = '{$id}'"),
            'digest swapped after install' => fn () => $admin->exec("UPDATE silokit_module_installations SET artifact_digest = 'sha256:" . str_repeat('f', 64) . "' WHERE installation_id = '{$id}'"),
            'deleted' => fn () => $admin->exec("DELETE FROM silokit_module_installations WHERE installation_id = '{$id}'"),
            'truncated' => fn () => $admin->exec('TRUNCATE silokit_module_installations'),
        ];
        foreach ($refused as $what => $attempt) {
            try {
                $attempt();
                self::fail("Allowed: {$what}");
            } catch (\PDOException) {
                $this->addToAssertionCount(1);
            }
        }
        $store->save(['status' => 'enabled'] + $installed);
        $store->save(['status' => 'disabled'] + $installed);
        $store->save(['status' => 'enabled'] + $installed);
        self::assertSame('enabled', $store->find($id)['status']);
    }
}
