<?php

declare(strict_types=1);

namespace SiloKit\Core\Policy;

use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Policy\Effect;
use SiloKit\Contracts\Policy\PolicyDecision;
use SiloKit\Contracts\Policy\PolicyDecisionPoint;
use SiloKit\Contracts\Policy\PolicyRequest;

/** Evaluates the Silo's active policy. No policy, or one that can't be loaded, means DENY. */
final class StoredPolicy implements PolicyDecisionPoint
{
    public function __construct(private readonly PolicyStore $store)
    {
    }

    public function decide(PolicyRequest $request): PolicyDecision
    {
        try {
            $document = $this->store->activeFor($request->context);
        } catch (\Throwable) {
            return new PolicyDecision(Id::generate(IdType::Decision), Effect::Deny, [], 'policy_unavailable');
        }

        return $document === null
            ? new PolicyDecision(Id::generate(IdType::Decision), Effect::Deny, [], 'no_policy')
            : (new PolicyEngine($document))->decide($request);
    }
}
