<?php

declare(strict_types=1);

namespace SiloKit\Core\Policy;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\Disclosure;
use SiloKit\Contracts\Policy\PolicyDecision;
use SiloKit\Contracts\Policy\PolicyRequest;

/**
 * Rule policy.field-disclosure (D71): a read through Policy's field rules. It authorizes the request through the
 * Authorizer, then removes every field the decision does not disclose. A withheld field is removed, never blanked.
 *
 * A read with a viewer is a sensitive read. Its audit record's `after` holds `disclosure`: the relation, the viewer's
 * PERSON, and the names of the fields disclosed and withheld, never their values. If that record can't be written,
 * nothing is disclosed (AUDIT_UNAVAILABLE). A FIELD_WITHHELD refusal is audited as a denial. A read without a viewer
 * is the application's own processing and is audited as the Authorizer audits any read.
 */
final class CoreDisclosure implements Disclosure
{
    public function __construct(private readonly Authorization $authorization, private readonly AuditWriter $audit)
    {
    }

    public function disclose(PolicyRequest $request, array $record): array
    {
        return $this->read($request, $record, []);
    }

    public function require(PolicyRequest $request, array $record, array $fields): array
    {
        return $this->read($request, $record, $fields);
    }

    /**
     * @param array<string, mixed> $record
     * @param list<string> $required
     * @return array<string, mixed>
     */
    private function read(PolicyRequest $request, array $record, array $required): array
    {
        $decision = $this->authorization->authorize($request);
        $shown = array_filter($record, static fn (string $field): bool => $decision->discloses($field), ARRAY_FILTER_USE_KEY);
        $hidden = array_values(array_diff(array_keys($record), array_keys($shown)));
        $missing = array_values(array_filter($required, static fn (string $f): bool => !$decision->discloses($f)));

        if ($missing !== []) {
            try {
                $this->record($request, $decision, AuditResult::Denied, 'field_withheld', [], $missing);
            } catch (\Throwable) {
                // Refused either way.
            }
            throw new SiloKitException(ErrorCode::FieldWithheld, 'Withheld by Policy: ' . implode(', ', $missing) . '.');
        }
        if ($request->viewer !== null) {
            try {
                $this->record($request, $decision, AuditResult::Success, $decision->reason, array_keys($shown), $hidden);
            } catch (\Throwable $e) {
                throw new SiloKitException(ErrorCode::AuditUnavailable, 'Read refused: audit unavailable.', $e);
            }
        }

        return $shown;
    }

    /**
     * @param list<string> $disclosed
     * @param list<string> $withheld
     */
    private function record(PolicyRequest $request, PolicyDecision $decision, AuditResult $result, string $reason, array $disclosed, array $withheld): void
    {
        $this->audit->record($request->context, $request->action, $request->resourceType, $request->resourceId, $result, $reason,
            after: ['disclosure' => [
                'relation' => $request->viewer?->relation,
                'viewer_person_id' => $request->viewer?->personId?->value,
                'fields' => $disclosed,
                'withheld' => $withheld,
            ]],
            decision: $decision->effect, policyVersion: $decision->policyVersion);
    }
}
