<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Timestamp;

/**
 * Contracts security/recovery-report (F1, F4: approved in principle). Enforces contract rule
 * recovery.order: no operation is enabled while a check it requires has not passed.
 */
final class RecoveryReport
{
    public const CHECKS = ['ledger_reconciliation', 'provider_reconciliation', 'idempotency_verified', 'outbox_reconciled',
        'financial_integrity', 'control_journal_replayed', 'deletions_reapplied', 'hub_silo_consistency'];

    /** Access reopens once the control journal is replayed, deletions re-applied and Hub/Silo agree (F4, spec 9.3). */
    public const ACCESS_REQUIRES = ['control_journal_replayed', 'deletions_reapplied', 'hub_silo_consistency'];

    /** Every money operation requires every check (spec 12.2.2; F1 adds refunds and internal spending). */
    public const OPERATIONS = ['payout', 'withdrawal', 'escrow_release', 'refund', 'internal_spend', 'reservation', 'access'];

    /** @var array<string, string> */
    private array $checks;
    /** @var array<string, ?Timestamp> operation => enabled_at */
    private array $enabled;
    private ?Timestamp $serviceRestoredAt = null;

    public function __construct(
        public readonly Id $recoveryId,
        public readonly Scope $scope,
        public readonly Timestamp $incidentAt,
        public readonly Timestamp $recoveredTo,
        public readonly bool $liveMoney,
    ) {
        $this->checks = array_fill_keys(self::CHECKS, 'pending');
        $this->enabled = array_fill_keys(self::OPERATIONS, null);
    }

    public static function start(Scope $scope, Timestamp $incidentAt, Timestamp $recoveredTo, bool $liveMoney): self
    {
        return new self(Id::generate(IdType::Recovery), $scope, $incidentAt, $recoveredTo, $liveMoney);
    }

    /** The financial checks the financial module answers (FinancialRecovery). */
    public const FINANCIAL_CHECKS = ['ledger_reconciliation', 'provider_reconciliation', 'financial_integrity'];

    /**
     * A new report that continues $previous for the same restore: its non-financial checks and its
     * reopening are carried over; the financial checks start again (a failed check is never overridden
     * in place, so re-checking is a new report).
     *
     * @param array<string, mixed> $previous contracts security/recovery-report
     */
    public static function continueFrom(array $previous): self
    {
        $scope = $previous['scope']['type'] === 'hub' ? Scope::hub() : Scope::silo(\SiloKit\Contracts\Identifier\SiloId::of($previous['scope']['silo_id']));
        $next = new self(Id::generate(IdType::Recovery), $scope, Timestamp::parse($previous['incident_at']), Timestamp::parse($previous['recovered_to']),
            (bool) $previous['live_money']);
        foreach ($previous['checks'] as $check => $status) {
            if (!\in_array($check, self::FINANCIAL_CHECKS, true) && \array_key_exists($check, $next->checks)) {
                $next->checks[$check] = $status;
            }
        }
        foreach ($previous['operations'] as $op) {
            if ($op['operation'] === 'access' && $op['enabled'] === true && $op['enabled_at'] !== null) {
                $next->enabled['access'] = Timestamp::parse($op['enabled_at']);
                $next->serviceRestoredAt = Timestamp::parse($previous['service_restored_at']);
            }
        }

        return $next;
    }

    public function pass(string $check): void
    {
        $this->set($check, 'passed');
    }

    public function fail(string $check): void
    {
        $this->set($check, 'failed');
    }

    public function check(string $check): string
    {
        return $this->checks[$check] ?? throw new \InvalidArgumentException("Unknown check '{$check}'.");
    }

    /** @return list<string> */
    public static function requiredFor(string $operation): array
    {
        if (!\in_array($operation, self::OPERATIONS, true)) {
            throw new \InvalidArgumentException("Unknown operation '{$operation}'.");
        }

        return $operation === 'access' ? self::ACCESS_REQUIRES : self::CHECKS;
    }

    public function canEnable(string $operation): bool
    {
        foreach (self::requiredFor($operation) as $check) {
            if ($this->checks[$check] !== 'passed') {
                return false;
            }
        }

        return true;
    }

    /** @throws SiloKitException RECOVERY_MODE when a required check hasn't passed */
    public function enable(string $operation, Timestamp $at): void
    {
        if (!$this->canEnable($operation)) {
            throw new SiloKitException(ErrorCode::RecoveryMode, "'{$operation}' stays disabled until its recovery checks pass.");
        }
        $this->enabled[$operation] ??= $at;
        if ($operation === 'access') {
            $this->serviceRestoredAt ??= $at;
        }
    }

    public function isEnabled(string $operation): bool
    {
        return ($this->enabled[$operation] ?? null) !== null;
    }

    /** @return array<string, mixed> */
    public function toContract(): array
    {
        $restored = $this->serviceRestoredAt ?? $this->recoveredTo;

        return [
            'recovery_id' => $this->recoveryId->value,
            'scope' => $this->scope->toContract(),
            'incident_at' => $this->incidentAt->toString(),
            'recovered_to' => $this->recoveredTo->toString(),
            'service_restored_at' => $restored->toString(),
            'rto_seconds' => max(0, $restored->value->getTimestamp() - $this->incidentAt->value->getTimestamp()),
            'rpo_seconds' => max(0, $this->incidentAt->value->getTimestamp() - $this->recoveredTo->value->getTimestamp()),
            'live_money' => $this->liveMoney,
            'acknowledged_financial_commits_lost' => null, // F4: unknown until the financial module reconciles
            'checks' => $this->checks,
            'operations' => array_map(fn (string $op): array => [
                'operation' => $op,
                'enabled' => $this->enabled[$op] !== null,
                'enabled_at' => $this->enabled[$op]?->toString(),
            ], self::OPERATIONS),
        ];
    }

    private function set(string $check, string $status): void
    {
        if (!\array_key_exists($check, $this->checks)) {
            throw new \InvalidArgumentException("Unknown check '{$check}'.");
        }
        if ($status === 'passed' && $this->checks[$check] === 'failed') {
            throw new \LogicException("Check '{$check}' failed; start a new recovery rather than overriding it.");
        }
        $this->checks[$check] = $status;
    }
}
