<?php

declare(strict_types=1);

namespace SiloKit\Core\Identity;

use SiloKit\Contracts\Database\WorkTransaction;
use SiloKit\Contracts\Identity\ErasureReport;
use SiloKit\Contracts\Identity\ErasureSubject;
use SiloKit\Contracts\Identity\PersonEraser;

/**
 * Core's own Hub data about a PERSON (D68 E3; rules identity.erasure, localization.preference): the display name
 * and preferred locale are cleared, the sign-in references deleted, the PERSONAs' attributes emptied. The PERSON
 * and PERSONA rows and their ids stay: ledger, escrow and audit records point at them, and nothing personal is
 * left behind them.
 */
final class CorePersonEraser implements PersonEraser
{
    public function name(): string
    {
        return 'module:core';
    }

    public function scope(): string
    {
        return self::HUB;
    }

    public function erase(WorkTransaction $tx, ErasureSubject $subject): ErasureReport
    {
        $pdo = $tx->connection();
        $report = new ErasureReport($this->name());
        $p = $pdo->prepare('UPDATE silokit_persons SET display_name = NULL, preferred_locale = NULL WHERE person_id = :p
            AND (display_name IS NOT NULL OR preferred_locale IS NOT NULL)');
        $p->execute(['p' => $subject->personId->value]);
        $refs = $pdo->prepare('DELETE FROM silokit_auth_refs WHERE person_id = :p');
        $refs->execute(['p' => $subject->personId->value]);
        $personas = $pdo->prepare("UPDATE silokit_personas SET attributes = '{}'::jsonb WHERE person_id = :p AND attributes <> '{}'::jsonb");
        $personas->execute(['p' => $subject->personId->value]);

        return $report->deIdentified('person', $p->rowCount())->erased('auth_ref', $refs->rowCount())->deIdentified('persona', $personas->rowCount());
    }
}
