# silokit/module-core

*Vibe it. Silo keeps it safe.*

SiloKit Core: the facade applications import, the Module Registry, and Core's Policy enforcement.
Build step 2b (spec v12.1.1 §5, §20). Its own repository under amendment v12.1.3 (D27). Depends at
build time only on [`silokit/module-core-contracts`](https://github.com/Silokit/module-core-contracts).

**Status:** 0.1.0-dev, conforming to [Silokit/contracts](https://github.com/Silokit/contracts)
**0.2.0** (pinned in `contracts.lock.json`). Not released. Not production software.

```php
// Boot once, from configuration (credentials from environment or vault):
$kernel = Kernel::postgres($config, $registry, $clock);

// Every request (spec 3.3):
$context = $kernel->context($authenticatedRequest, live: $isMoneyOrAdmin); // isolated, verified Silo
$kernel->authorize($context, 'CONFIRM', 'order', $orderId, ['is_owner' => $isOwner]); // Policy + Audit
$kernel->transactions()->run($context, fn (PDO $pdo) => /* business work */ null);
```

```php
use SiloKit\Core\SiloKit;

$kit = new SiloKit(siloId: 'SILO-MY-FAKA-ZA', modules: $registry);
$kit->extension('domain'); // canonical
$kit->domain;              // alias (D6); ModuleNotInstalled if absent, never auto-installs
```

`siloId` is only the Silo the app *requests*. Business operations run under a verified `SiloContext`
from the Silo resolver (spec 3.3).

## Built so far

| Component | What it guarantees |
| --- | --- |
| `Policy\PolicyEngine` | Deny by default: any matching DENY wins, an ALLOW must match, otherwise DENY. A rule naming nobody matches nobody. A missing or loosely typed attribute never satisfies a condition. A policy never applies across Silos. Service principals match by id, never by role |
| `Policy\Authorizer` | Every denial is audited. Allowed sensitive actions are audited, and refused (`AUDIT_UNAVAILABLE`) if the audit can't be written. An audit outage never turns a denial into an allow |
| `Module\Registry` | Nothing boots unless the whole module set is compatible: Core and contracts constraints, dependency presence and versions, no cycles, mandatory modules present, financial enforcement present when money is enabled |
| `Module\Installer` | Exact versions only, by authorized operators, audited. Every contract guard checked: digest computed here and Ed25519-signed provenance from a trusted release key, approved source, pinned version, whole-set compatibility and no cycles, and our own security scan (a provenance claim never replaces it). Failures are `rejected` with `MODULE_UNTRUSTED` / `MODULE_INCOMPATIBLE`; success emits `ModuleInstalled` |
| `SiloKit` facade | One import; `extension()` plus read-only aliases |
| `Silo\Resolver` | Spec 3.3: membership first, then Silo status, so non-members learn nothing (missing, suspended and foreign Silos look the same). Roles come from the Hub. A Hub answer about another subject is rejected. Service principals act in exactly one Silo. Hub outages fail closed. With Sniffer Dog wired in, every request is rate-checked by address and every credential use is reported (`SecurityEvent::tokenUsed`); a replayed credential is refused as `UNAUTHENTICATED` before resolution |
| `Silo\CachedMembershipDirectory` | F7: membership reused for at most 60 s, never for live (money/admin) checks; only "member" answers are cached |
| `Idempotency\IdempotentExecutor` | Claim, run, complete. Duplicates get the stored result; changed payloads conflict; an interrupted run needs reconciliation and is never re-run; a proven no-effect failure replays as the same error |
| `Kernel` | Wires Core from configuration; rejects inconsistent configuration at boot. **Gate 1 acceptance test** passes: an app resolves isolated Silos, gets authorized contexts, has Policy enforced and every decision audited |
| `Lifecycle\SiloLifecycle` | Provision (recorded workflow; a failure ends in `provisioning_failed` + `needs_attention`, never silent), suspend, reactivate, order deletion and apply it, re-apply tombstones after a restore. Performed only by platform operators authorized in the platform-owned Silo, with live membership, never with a context inside the target Silo. Every contract guard enforced (`Guards`); compare-and-set on status and registry version; events sequenced per Silo |
| Deletion (F5) | Refused unless there are no unsettled funds, no open disputes, no legal holds and a retention plan exists; refused outright if money modules are installed but no financial position can answer. Tombstone is durable before anything is erased |
| `Audit\Checkpointer`, `CheckpointVerifier` | Ed25519-signed checkpoints of a stream head (key from the vault, stored write-once in independent storage; validated against the checkpoint schema). Verification detects a removed tail, edits, a checkpoint moved back, another key or another location |
| Hub audit | Every lifecycle change writes a Hub audit record in the same Hub transaction: about the target Silo, by the platform operator; refused or concurrent changes leave none |
| `Event\Dispatcher` | In-process delivery to module `Consumer`s; each consumer's receipt commits with its effect (`EventTransaction`), so duplicates skip and a failed consumer is retried without repeating the others |
| `Event\SiloOutboxWorker` | Relays one Silo's outbox as that Silo's own worker principal (`outbox_workers`, no wildcard scope): it must resolve into the Silo and be allowed `PUBLISH` on `outbox`; events scoped to another Silo are refused |
| `Event\OutboxRelay` + `OutboxStore` | Storage-independent relay: backoff (2, 4, 8 … s, max 1 h), publish once, dead-letter after max attempts, stale lease holders can't settle. One relay for Silo and Hub outboxes |
| `Recovery\SiloRestore`, `RecoveryReport` | Silo restore (spec 12.2): closes the Silo (`active → migrating`), restores through a `Restorer` port, re-applies tombstones, moves interrupted idempotency keys to `needs_reconciliation`, returns interrupted outbox messages to `pending`, and checks the audit chain against the latest signed checkpoint. Reopens only when access checks pass and one writable primary is confirmed. Money stays off until every check, the financial ones included, passes; without a financial module those stay `pending`, never faked. Report validates against the contract and is saved to the Hub |
| `SiloRestore::resumeMoney()`, `Recovery\ReportRecoveryPause` | After a restore whose financial checks didn't all pass, an operator with restore authority re-runs them; a **new** report continues the latest one (a failed check is never overridden) and enables the money operations they now allow. `ReportRecoveryPause` implements contracts `RecoveryPause` from the latest report: never restored means not paused; after a restore, an operation is paused until enabled; an unknown operation or an unreadable store means paused |
| `Audit\FileSigningKeys`, `FileCheckpointStore` | Local adapters for self-hosted installs: Ed25519 keys by `vault://` reference (secret keys must be 0600; no path escapes), and write-once checkpoint files (exclusive create, then read-only) |
| `Config\AppConfig` | `silokit.yaml` per contract: `real_money` can never be enabled here; production requires Sniffer Dog `guard_dog`. Passes all three contract fixtures |
| `Operations`, `bin/silokit` | Operations wiring (privileged maintenance connections kept apart from the app's, validated at boot) and the CLI: `config:check`, `keys:generate`, `migrate:hub`, `migrate:silo`, `audit:checkpoint`. Database errors are reported without connection details |
| `Policy\StoredPolicy` | Uses the Silo's active policy document; no policy, or a policy store outage, means DENY |
| `Http\RequestHeaders`, `Http\ErrorResponder` | Contract headers (IDs validated, never silently replaced; `X-Silo-Id` only a hint; `Idempotency-Key` per the contract pattern) and `application/problem+json` errors that never leak internal messages |
| `Audit\AuditRecorder` | Contract audit records (validated against the JSON Schema), hash-chained per Silo stream, sequence conflicts retried, never-log fields redacted at any depth, outages become `AUDIT_UNAVAILABLE` |

## Gate 2 acceptance (verified on PostgreSQL 16)

`tests/Integration/Gate2AcceptancePgTest` runs the combination Core pins (D27): `module-core`,
`module-security` and `module-ecommerce`, wired for real. Contexts come from Hub resolution, Policy
from stored documents, Sniffer Dog's rules and freezes live in the Hub, and the restore is Core's own.

1. **A complete simulated sale:** catalogue, order, checkout, a signed webhook (a duplicate is
   ignored, a forged one quarantined and counted by Sniffer Dog), the provider's API confirms, the
   order is paid. A buyer's refund attempt is denied by Policy **and audited** (PT08). A platform
   freeze on the order blocks its release, with nothing half-done; lifting it lets the sale complete
   and pays the seller's wallet. The seller withdraws.
2. **Partial settlement and recovery:** a dispute resolved 60/40 leaves a refund with an unknown
   outcome. After a restore the shop reopens but **money stays off** (withdrawals answer
   `RECOVERY_MODE`); once the outcome is known and reconciliation passes, `resumeMoney()` re-enables
   it (PT18, PT22).

Both end with the financial invariants: the whole Ledger balances per currency, every escrow keeps
funded = held + released + refunded, all four reconciliation runs pass, the Silo audit chain verifies,
and no payment is in live mode. A third scenario places orders too fast: the 11th is refused and Sniffer Dog's
freeze on the account is recorded **and audited**.

**Wiring Sniffer Dog:** give it its own connections (its own `SiloTransaction`). A freeze it decides on
during an application's unit of work is then authorized and audited in its own session. Callers report
signals before writing any audit record in their transaction, and the standalone audit writer waits
at most `PgAuditWriter::LOCK_TIMEOUT` for the Silo's stream, so a mistake fails as `AUDIT_UNAVAILABLE`
instead of hanging. Concurrency (PT15, PT17) is proven with separate processes in
`module-ecommerce`. The test found two bugs, both fixed: authorization inside a unit of work denied
everything (the Policy read needed a second transaction on the same connection), and a withdrawal
could see an older failed reconciliation run when two completed at the same instant.

## PostgreSQL storage (verified on PostgreSQL 16)

Every adapter and migration below runs in the integration suite against a real PostgreSQL 16
database: 24 tests, all passing on 1 Dec 2026 (126 in the whole suite). They were also checked for teeth: with row-level
security removed, without the maintenance Silo context, or with a session-wide (not
transaction-local) Silo setting, the suite fails.

| Component | What it guarantees |
| --- | --- |
| `database/migrations/hub`, `silo` | Hub tables; Silo tables with `silo_id` on every row and **forced row-level security**; audit append-only triggers; idempotency retention ≥ 90 days; outbox with lease token |
| `Database\SiloTransaction` | Every Silo unit of work in one transaction with a transaction-local Silo setting, so pooled connections can't leak context |
| `Database\Migrator` | Ordered, checksummed, additive-only migrations (the additive guard *is* unit-tested) |
| `Postgres\PgHub` | Membership, service principal and Silo registry reads |
| `Postgres\PgAuditLog` | Append with `(stream, sequence)` uniqueness → `AuditSequenceConflict` |
| `Postgres\PgIdempotencyStore` | Atomic claim via `ON CONFLICT DO NOTHING`; keys stored only as SHA-256 |
| `Postgres\PgPolicyStore`, `PgAuditWriter`, `Kernel::postgres()` | Active policy per Silo (migration 0002); each audit record in its own Silo transaction so denials survive a business rollback |
| `Postgres\PgSiloAdministration`, `PgSiloStorage`, hub migration 0002 | Hub control journal and tombstones (append-only; a tombstone may only gain `applied_at`, once), workflows, legal holds, Hub outbox; erasure on a maintenance connection that sets the Silo context (row-level security is forced, even for it) and keeps audit records |
| `Postgres\PgHubAuditLog`, hub migration 0003 | Hub audit stream, append-only |
| `Postgres\PgEventTransaction`, silo 0003, hub 0005 | Consumer receipts (unique on consumer + event_id) committed with the consumer's effect |
| `Postgres\PgRecoveryStorage`, `PgRecoveryReports`, hub migration 0004 | Post-restore reconciliation on a maintenance connection with the Silo context set; recovery reports in the Hub |
| `Postgres\PgSiloWork` (contracts `SiloWork`), `Kernel::work()` | Modules' atomic work (spec 6.3): their rows, Audit records and Outbox events in one Silo transaction, all or nothing; per-Silo audit serialization; bounded retries on serialization failures and deadlocks. It is also the modules' **Authorization**: inside a unit of work, Policy is read and allowed sensitive decisions are audited through the work's own transaction, and denials are audited right after it ends, so they're kept even when the work rolls back. `runIdempotent()` (D55) puts the Silo's idempotency record in the same transaction: claimed first, the result stored with the effect, a duplicate replayed, a concurrent one waiting for the first, a failed attempt leaving no record |
| Module tables, silo migration 0004 | `silokit_protect_table()` gives a module table Core's forced row-level security; modules never touch row-level security themselves. `Migrator` runs module migrations in their own namespace (`module:<name>`) and rolls back any migration that leaves a table with a `silo_id` column unprotected (`Operations::migrateSiloModule()`) |
| `Postgres\PgInstallationStore`, hub migration 0006 | Module installation records; the database enforces the contract lifecycle (new rows `requested`, contract transitions only, identity and artifact digest fixed, no delete or truncate). `ModuleInstalled` commits with the record via the Hub outbox |
| `Postgres\PgOutbox`, `PgOutboxStore` | Outbox rows commit with the business change; relay claims with `SKIP LOCKED`, retries with backoff, dead-letters, and settles only with its lease token |

Integration tests (`tests/Integration`, group `pgsql`) cover cross-Silo access, pooled-connection
leakage, audit immutability and races, idempotency atomicity across connections, outbox atomicity
and relay retries, consumer receipts, Hub-backed resolution, the Gate 1 acceptance flow, Silo
lifecycle and erasure, post-restore reconciliation and Hub events. Each test class gets throwaway
databases plus application and maintenance roles **without superuser or BYPASSRLS**, since
superusers ignore row-level security.

```bash
scripts/test-postgres.sh                          # Docker: PostgreSQL 16 + PHP 8.3 with pdo_pgsql
# or against your own server:
SILOKIT_TEST_PG_DSN='pgsql:host=localhost;port=5432;dbname=postgres' \
SILOKIT_TEST_PG_USER=postgres SILOKIT_TEST_PG_PASSWORD=... composer test
```

The role in that DSN must be able to create databases and roles. In CI, `SILOKIT_REQUIRE_PG=1`
turns a missing database into a failure instead of a skip. The script streams the code into the
container with `tar` because Docker Desktop on Linux only shares the home directory by default.

## Written, not yet run against PostgreSQL (adoption track T1.2, D38)

Code and integration tests exist; the tests have **not** run yet, so none of this is verified.

| Component | What it is meant to guarantee |
| --- | --- |
| `Identity\PersonErasures`, `CorePersonEraser`, hub migration 0011 | Erasing a PERSON (D68, rule identity.erasure). `orderErasure` checks the erasers (`ERASURE_UNAVAILABLE`), the financial positions (`FINANCIAL_ENFORCEMENT_UNAVAILABLE`) and the guards, then in one Hub transaction writes the Hub tombstone (`silokit_person_tombstones`) and one `person_data` tombstone per Silo, revokes the PERSONAs and sets the PERSON `erased` (`PersonErasureOrdered`). `apply()` (a worker) runs the Hub erasers with the Hub tombstone, each Silo's erasers in its unit of work, completes erasures (`PersonErased`) and signals any still open after 24 hours; `reapplySilo` / `reapplyHub` after a restore. Erasers: Core's (name, locale, sign-in references, PERSONA attributes), modules' (`ProvidesPersonErasers`, manifest `personal_data`) and the application's (`Application::$erasures->register()`). *Setup:* the Hub application role needs INSERT and UPDATE on `silokit_tombstones`, `silokit_person_*`, and DELETE on `silokit_auth_refs` |
| `Postgres\PgPersonDirectory`, hub migration 0008 | contracts `Identity\PersonDirectory` for framework integrations: PERSON lookup by exact auth_ref, creation, linking a second sign-in, PERSONAs in the context Silo. Service principals only, Policy on `person` / `persona`, audited in the Hub chain. One PERSON per auth_ref (primary key). Hub-scoped idempotency records commit in the same Hub transaction as the effect (rule idempotency.atomic-completion). Erasure is ordered here through `Identity\PersonErasures` (D68); a directory built without it refuses with `ERASURE_UNAVAILABLE` |
| `Postgres\PgPolicyInstallations`, silo migration 0005 | contracts `Policy\PolicyInstallations` (rule policy.install): a document becomes active only through its `security_policy` change, approved by someone other than the proposer for the document's digest; the active one is superseded in the same transaction; the database refuses edits and backward moves. A Silo's first document is still seeded by the operator's setup (a Silo with no Policy denies everything) |
| `Event\Publisher` | Now extends contracts `Event\BrokerPublisher`; `OutboxRelay` and `Operations::hubRelay()` accept any broker publisher |

Booted applications get the directory and installations as `Application::$persons` and `::$policies`.

## Not built yet

The logic above is storage-independent and tested with in-memory doubles that live only in
`tests/`. Still to do:

- A production `Restorer` (WAL archive + base backup, point-in-time recovery) and backup integrity
  checks; full-platform (Hub) recovery.
- Erasers for module-owned tables, and `person_data` / `record_set` tombstones.
- Vault and object-lock adapters for production (file adapters exist for self-hosted installs), and a
  schedule that checkpoints every stream.
- A broker publisher for out-of-process consumers (in-process delivery exists; integrations implement
  contracts `BrokerPublisher`, for example the Symfony bundle).
- Recording idempotency completion atomically with the business effect **in Silo operations**
  (`PgIdempotencyStore` still completes separately; the Hub directory's records are atomic).
- The Live Agent (`src/Core/Agent/`).

- Production `ArtifactSource` (registry download) and `ReleaseKeys` (key registry with rotation),
  and enable/disable of installed modules (the database already enforces those transitions).

**Storage adapters must read audit records back as JSON objects** (`json_decode($json, false)`);
decoding `{}` to an array changes the hash.

## Develop

```bash
# Until module-core-contracts is on GitHub, resolve it from a sibling checkout:
cp composer.json composer.local.json   # then set repositories to a path repo: ../module-core-contracts
COMPOSER=composer.local.json composer install
git clone https://github.com/Silokit/contracts .contracts && git -C .contracts checkout v0.2.0
composer test
```

Once `Silokit/module-core-contracts` is pushed, a plain `composer install` works. CI uses the shared
workflow in `Silokit/.github`.
