<?php

declare(strict_types=1);

namespace SiloKit\Core\Postgres;

use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Core\Module\InstallationStore;

/**
 * Module installation records in the Hub (hub migration 0006). Each save is one Hub transaction: the
 * record and its event (ModuleInstalled) commit together through the Hub outbox, or neither does.
 * The table's trigger rejects anything outside the contract lifecycle.
 */
final class PgInstallationStore implements InstallationStore
{
    public function __construct(private readonly \PDO $hub)
    {
    }

    public function save(array $installation, ?EventEnvelope $event = null): void
    {
        $this->hub->beginTransaction();
        try {
            $row = [
                'id' => $installation['installation_id'],
                'scope' => json_encode($installation['scope'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
                'name' => $installation['name'], 'version' => $installation['pinned_version'], 'digest' => $installation['artifact_digest'],
                'status' => $installation['status'], 'decision' => $installation['authorization_decision_id'], 'rejection' => $installation['rejection_code'],
            ];
            // Update first: an upsert would fire the insert trigger, which accepts only new 'requested' rows.
            $u = $this->hub->prepare('UPDATE silokit_module_installations SET scope = :scope::jsonb, name = :name, pinned_version = :version,
                    artifact_digest = :digest, status = :status, authorization_decision_id = :decision, rejection_code = :rejection
                WHERE installation_id = :id');
            $u->execute($row);
            if ($u->rowCount() === 0) {
                $this->hub->prepare('INSERT INTO silokit_module_installations
                        (installation_id, scope, name, pinned_version, artifact_digest, status, authorization_decision_id, rejection_code)
                    VALUES (:id, :scope::jsonb, :name, :version, :digest, :status, :decision, :rejection)')->execute($row);
            }
            if ($event !== null) {
                $this->hub->prepare('INSERT INTO silokit_hub_outbox (event_id, event) VALUES (:id, :event::jsonb)')->execute([
                    'id' => $event->eventId->value,
                    'event' => json_encode($event->toContract(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                ]);
            }
            $this->hub->commit();
        } catch (\Throwable $e) {
            $this->hub->rollBack();
            throw $e;
        }
    }

    /** @return array<string, mixed>|null the contract record */
    public function find(string $installationId): ?array
    {
        $q = $this->hub->prepare('SELECT installation_id, scope, name, pinned_version, artifact_digest, status, authorization_decision_id, rejection_code
            FROM silokit_module_installations WHERE installation_id = :id');
        $q->execute(['id' => $installationId]);
        $row = $q->fetch(\PDO::FETCH_ASSOC);
        if ($row === false) {
            return null;
        }
        $row['scope'] = json_decode((string) $row['scope'], true, 8, JSON_THROW_ON_ERROR);

        return $row;
    }
}
