<?php

declare(strict_types=1);

namespace SiloKit\Core\Tests\Integration;

use SiloKit\Contracts\Audit\AuditChain;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Core\Kernel;
use SiloKit\Core\Module\Registry;
use SiloKit\Core\Tests\Doubles\FixedClock;

/** Gate 1 acceptance against PostgreSQL, wired by Kernel::postgres(). */
final class Gate1AcceptancePgTest extends PgTestCase
{
    public function testABasicApplicationIsIsolatedAuthorizedAndAuditedInPostgres(): void
    {
        $dsn = (string) getenv('SILOKIT_TEST_PG_DSN');
        $hubAdmin = self::connect(self::withDb($dsn, self::$hubDb));
        $person = Id::generate(IdType::Person);
        $buyer = Id::generate(IdType::Persona);
        $policyId = Id::generate(IdType::Policy);
        $hubAdmin->exec("INSERT INTO silokit_silos (silo_id, kind, status, country, timezone, placement_ref) VALUES
            ('SILO-G1-FAKA', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'pl-main'),
            ('SILO-G1-OTHER', 'tenant', 'active', 'ZA', 'Africa/Johannesburg', 'pl-main')");
        $hubAdmin->exec("INSERT INTO silokit_persons (person_id, status) VALUES ('{$person}', 'active')");
        $hubAdmin->exec("INSERT INTO silokit_personas (persona_id, person_id, silo_id, role, status) VALUES ('{$buyer}', '{$person}', 'SILO-G1-FAKA', 'buyer', 'active')");
        $doc = json_encode(['policy_id' => (string) $policyId, 'version' => '1.0.0', 'silo_id' => 'SILO-G1-FAKA', 'rules' => [[
            'rule_id' => 'buyer-confirms-own', 'effect' => 'ALLOW', 'roles' => ['buyer'], 'actions' => ['CONFIRM'],
            'resource_types' => ['order'], 'conditions' => [['attribute' => 'is_owner', 'operator' => 'is_true']]]]]);
        self::$admin->prepare("INSERT INTO silokit_policy_documents (silo_id, policy_id, version, document, active)
            VALUES ('SILO-G1-FAKA', ?, '1.0.0', ?::jsonb, true)")->execute([(string) $policyId, $doc]);

        $app = ['username' => self::$appRole, 'password' => self::$appPassword];
        $kernel = Kernel::postgres([
            'connections' => ['hub' => ['dsn' => self::withDb($dsn, self::$hubDb)] + $app, 'silo_main' => ['dsn' => self::withDb($dsn, self::$siloDb)] + $app],
            'hub_connection' => 'hub',
            'placements' => ['pl-main' => 'silo_main'],
        ], new Registry([], '0.1.0', '0.2.0'), new FixedClock());
        $request = static fn (string $silo): AuthenticatedRequest => new AuthenticatedRequest(Principal::persona($person, $buyer),
            Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext(null, null, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $silo);

        $faka = $kernel->context($request('SILO-G1-FAKA'), live: true);
        $kernel->authorize($faka, 'CONFIRM', 'order', null, ['is_owner' => true], sensitive: true);
        foreach ([fn () => $kernel->context($request('SILO-G1-OTHER')), fn () => $kernel->authorize($faka, 'CONFIRM', 'order', null, ['is_owner' => false])] as $i => $attempt) {
            try {
                $attempt();
                self::fail("Attempt {$i} was allowed.");
            } catch (SiloKitException $e) {
                self::assertSame($i === 0 ? ErrorCode::SiloAccessDenied : ErrorCode::PolicyDenied, $e->errorCode);
            }
        }

        $records = array_map(static fn (array $r): array => get_object_vars(json_decode($r['record'], false)),
            self::$admin->query("SELECT record::text AS record FROM silokit_audit_records WHERE silo_id = 'SILO-G1-FAKA' ORDER BY sequence")->fetchAll());
        self::assertSame(['success', 'denied'], array_column($records, 'result'));
        self::assertTrue(AuditChain::verify($records));
    }
}
