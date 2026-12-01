<?php

declare(strict_types=1);

namespace SiloKit\Core\Recovery;

use SiloKit\Contracts\Identifier\SiloId;

/** Supplied by the financial module. Without it the financial checks stay pending and money stays off. */
interface FinancialRecovery
{
    /** @return array{ledger_reconciliation: bool, provider_reconciliation: bool, financial_integrity: bool} */
    public function reconcile(SiloId $siloId): array;
}
