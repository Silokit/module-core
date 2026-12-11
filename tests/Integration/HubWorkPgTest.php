<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Event\EventEnvelope;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Core\Postgres\PgHubWork;
use SiloKit\Core\Tests\Contexts;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** A module's Hub unit of work (D52 A4): the module's write, its Hub audit record and its Hub event commit together or not at all. */
final class HubWorkPgTest extends PgTestCase
{
    private function work(): PgHubWork
    {
        $connections = self::appConnections();

        return new PgHubWork(static fn (): \PDO => $connections->get('hub'), new FixedClock());
    }

    private function event(): EventEnvelope
    {
        $context = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-HUBWORK');

        return new EventEnvelope(Id::generate(IdType::Event), 'SessionStarted', 1, Scope::hub(), 'session', 'ses_test', 1,
            (new FixedClock())->now(), 'module-auth', $context->correlationId, null, $context->requestId, ['x' => 1]);
    }

    public function testAuditAndEventCommitWithTheWork(): void
    {
        $context = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-HUBWORK');
        $event = $this->event();
        $auditId = $this->work()->run($context, function (WorkTransaction $tx) use ($context, $event): string {
            $tx->outbox()->add($event);

            return $tx->audit()->record($context, 'START_SESSION', 'auth_session', 'ses_test', AuditResult::Success);
        });

        $hub = self::appConnections()->get('hub');
        $q = $hub->prepare("SELECT record ->> 'action', silo_id FROM silokit_hub_audit_records WHERE audit_id = :id");
        $q->execute(['id' => $auditId]);
        self::assertSame(['START_SESSION', 'SILO-HUBWORK'], $q->fetch(\PDO::FETCH_NUM));
        $q = $hub->prepare("SELECT event ->> 'event_type' FROM silokit_hub_outbox WHERE event_id = :id");
        $q->execute(['id' => $event->eventId->value]);
        self::assertSame('SessionStarted', $q->fetchColumn());
    }

    public function testAFailureLeavesNothing(): void
    {
        $context = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-HUBWORK');
        $event = $this->event();
        try {
            $this->work()->run($context, function (WorkTransaction $tx) use ($context, $event): void {
                $tx->outbox()->add($event);
                $tx->audit()->record($context, 'START_SESSION', 'auth_session', 'ses_rolled_back', AuditResult::Success);
                throw new \RuntimeException('the module failed');
            });
            self::fail('no failure');
        } catch (\RuntimeException) {
        }
        $q = self::appConnections()->get('hub')->prepare('SELECT count(*) FROM silokit_hub_outbox WHERE event_id = :id');
        $q->execute(['id' => $event->eventId->value]);
        self::assertSame(0, (int) $q->fetchColumn());
    }

    public function testOnlyHubEvents(): void
    {
        $context = Contexts::service(Id::generate(IdType::ServicePrincipal), 'SILO-HUBWORK');
        $this->expectException(\LogicException::class);
        $this->work()->run($context, function (WorkTransaction $tx) use ($context): void {
            $tx->outbox()->add(new EventEnvelope(Id::generate(IdType::Event), 'X', 1, Scope::silo($context->siloId), 'x', 'x', 1,
                (new FixedClock())->now(), 'module-auth', $context->correlationId, null, null, []));
        });
    }
}
