<?php

declare(strict_types=1);

namespace SiloKit\Core\Event;

use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Context\SiloResolver;
use SiloKit\Contracts\Event\Consumer;
use SiloKit\Contracts\Event\EventTransaction;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Core\Policy\Authorizer;

/**
 * Publishes one Silo's outbox as that Silo's own service principal (spec 3.4: no wildcard Silo
 * scope; each job opens one verified context per Silo). The principal must resolve into the Silo and
 * be allowed PUBLISH on "outbox" by the Silo's Policy, or nothing is published.
 */
final class SiloOutboxWorker
{
    /**
     * @param array<string, string> $workers SILO-ID => service principal id (spn_…)
     * @param \Closure(SiloContext): OutboxStore $storeFor
     * @param \Closure(SiloContext): EventTransaction $transactionFor
     */
    public function __construct(
        private readonly SiloResolver $resolver,
        private readonly Authorizer $authorizer,
        private readonly array $workers,
        private readonly \Closure $storeFor,
        private readonly \Closure $transactionFor,
    ) {
    }

    /**
     * @param iterable<Consumer> $consumers
     * @return array{published: int, retried: int, dead_lettered: int}
     */
    public function run(SiloId $siloId, iterable $consumers, int $batch = 100): array
    {
        $principal = $this->workers[$siloId->value] ?? throw new \InvalidArgumentException("No outbox worker principal is configured for {$siloId}.");
        $context = $this->resolver->resolve(new AuthenticatedRequest(
            Principal::service(Id::of(IdType::ServicePrincipal, $principal)),
            Id::generate(IdType::Request),
            Id::generate(IdType::Correlation),
            new SecurityContext(null, null, AuthenticationAssurance::ServiceCredential, RiskLevel::Low),
            $siloId->value,
        ));
        $this->authorizer->authorize(new PolicyRequest($context, 'PUBLISH', 'outbox', null));

        $dispatcher = new Dispatcher($consumers, function (array $envelope) use ($context): EventTransaction {
            // Never process another Silo's event under this Silo's context.
            if (($envelope['scope']['type'] ?? null) !== 'silo' || ($envelope['scope']['silo_id'] ?? null) !== $context->siloId->value) {
                throw new \UnexpectedValueException("Event {$envelope['event_id']} is not scoped to {$context->siloId}.");
            }

            return ($this->transactionFor)($context);
        });

        return (new OutboxRelay(($this->storeFor)($context), $dispatcher))->runOnce($batch);
    }
}
