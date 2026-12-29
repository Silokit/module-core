# Changelog

## Unreleased (0.1.0-dev)

- **Agents acting for a person (D73 AG4–AG6, contracts `9e02415`).** `PolicyEngine` checks rule `policy.agent-client`
  before any rule for a request with `initiated_via: agent`, against the live delegation the context carries:
  `delegation_missing`, `agent_client_blocked`, `never_delegable` (the SiloKit-wide AG5 list) and `scope_not_granted`
  all DENY, whatever the rules say. Past that the rules apply as to the person, with `agent.client_status` set, so a
  rule may ask for a verified agent; a caller's own `agent.*` attributes are dropped. `Authorizer` refuses
  `scope_not_granted` with `SCOPE_NOT_GRANTED` (403) and every other denial with `POLICY_DENIED`. Audit records the
  agent: `security_context` has `initiated_via: agent`, assurance `delegated`, `agent_client_id` and `delegation_id`,
  and the actor stays the person. `Resolver` passes `AuthenticatedRequest::$delegation` into the context, and Core's
  erasure context in another Silo keeps it. Needs module-core-contracts with `AuthenticatedRequest::$delegation`.
  184/184 on PostgreSQL 16.

- **Field disclosure by viewer (D71, contracts 340dd1f).** `PolicyEngine` evaluates rule `policy.field-disclosure`:
  `viewers` match the request's viewer, `viewer.relation` comes only from it, and the decision gives the union of the
  matching ALLOW rules' `fields` minus what DENY rules with `fields` withhold (`no_fields_disclosed` when nothing is
  left). `PolicyDocument` accepts `fields` (READ only) and `viewers`. New `CoreDisclosure`: authorizes, removes withheld
  fields, refuses a required one with `FIELD_WITHHELD`, and audits a read with a viewer (field names in `after`, never
  values; `AUDIT_UNAVAILABLE` if it can't). 181/181 on PostgreSQL.

- **Phones erased last (D68, contracts `6bd431b`).** Before each Silo tombstone, `PersonErasures` asks extensions
  implementing `ErasureAddresses` (module-auth) for the PERSON's addresses and gives them to the Silo erasers in
  `ErasureSubject::$addresses`; they are never stored. Once every tombstone is applied, the `hub_final` erasers run
  in the same Hub unit of work that records the erasure `applied` and publishes PersonErased. If one fails, the
  erasure stays `ordered` (`erasure()` reports `applied` only after the final step) and is signalled when overdue.
  `reapplyHub` runs the final step again for applied erasures. `register()` accepts `hub_final`. BootPgTest pins
  ecommerce 0.2.0. 173/173 (PostgreSQL included).

- **Erasing a PERSON (D68, amendment v12.1.34).** Contracts pinned at `7ddaec7` (D67 and D68; identity
  1.0.0-rc.4, module 1.0.0-rc.3). `Identity\PersonErasures` and `CorePersonEraser`; Hub migration
  `0011_person_erasure` (erasures, Hub tombstones, PERSON legal holds, append-only); `PgPersonDirectory`
  `orderErasure`, `erasure`, `placeLegalHold`, `releaseLegalHold`; `ModuleManifest::$personalData`;
  `Application::$erasures`; `SiloLifecycle` hands `person_data` tombstones to the erasers after a restore (fails
  closed with `ERASURE_UNAVAILABLE` without them) and marks them applied when the whole Silo is erased;
  `Operations::lifecycle()`/`restore()` take the erasures; `PgHubWork::transactionOn`. Silo tombstones are marked
  applied in the Hub after the Silo's erasers commit (two databases; erasers are idempotent). 172/172 on
  PostgreSQL 16.

- **Assistant-initiated actions (D64, amendment v12.1.31).** Contracts pinned at `c5009e7` (from `63f3711`; the
  whole suite passes on the new pin, 167/167 on PostgreSQL 16). `PolicyEngine` takes `security.initiated_via` from
  the request's security context and ignores a caller's own `security.*` attributes (rule policy.initiated-via);
  audit records carry `initiated_via` in `security_context` when it is `assistant`.

- **`PgSiloWork::runIdempotent()` (D55, amendment v12.1.22; rule idempotency.atomic-completion).** The record in
  `silokit_idempotency_records` is inserted first, as `completed` with 90 days' retention, in the unit's own
  transaction; the work runs only for a new key and its result is stored with its effect. A completed key
  replays its stored result (the first call returns it read back the same way, so key order and empty objects
  match); a changed request is `IDEMPOTENCY_CONFLICT`; a failure rolls the claim back. PostgreSQL-tested,
  including a second process with the same key that waits and replays, or runs when the first rolls back.
  Core's own `IdempotentExecutor` is unchanged (D55 I8).

- **`PgPersonDirectory::get()`** (operation getPerson): the PERSON by id, under Policy READ on person as
  a service principal. PostgreSQL-tested.

- **Application tables (D53, amendment v12.1.20; rules application.*).**
  - `silokit.yaml` accepts optional `application.id` and `application.migrations` (`AppConfig::$applicationId`,
    `$migrations`). An id SiloKit or a module owns is refused.
  - `Operations::migrateApplication($placementRef, $config, $projectDir)` runs the application's migrations in
    namespace `app:<id>`, on Silo databases only. The migrator adds the application rules to the additive ones:
    - nothing outside the `<id>_` prefix, and no grants, schemas, extensions or roles;
    - every application table has `silo_id` and Core's isolation.
    Otherwise the migration is rolled back.
  - Silo migration `0006` adds `silokit_append_only(table)`.
  - `Application::work()` hands the application Core's `SiloWork`.
  - `ApplicationTablesPgTest` passes on PostgreSQL 16 (11 Dec 2026), and so does the whole integration suite
    (53), including framework-integration §7 points 6–8.
  - Contracts pinned at `63f3711`; needs module-core-contracts `dedd4bf`.

- **`ModuleServices::persons()` and `extension()`** (module-core-contracts `HubServices`): the Hub
  `PgPersonDirectory`, and the extension of a module booted before the caller. Needs module-core-contracts `8aae88a`. Contracts pin moved to
  `29483fd` (authentication 0.1.0); the conformance suite passes there, and so do the 49 integration tests
  on PostgreSQL 16 (11 Dec 2026).

- **Hub units of work for modules (D52 A4).** `ModuleServices` implements `HubServices::hubWork()`:
  `PgHubWork`, one transaction on the Hub's application connection with the Hub audit stream (its chain
  locked for the transaction) and the Hub outbox (Hub-scoped events only), retried on serialization
  failures. `Operations::migrateHubModule()` runs a module's Hub migrations in its own namespace, add-only.
  `HubWorkPgTest` passes on PostgreSQL 16 (11 Dec 2026), and so does the whole integration suite (49).
  Needs module-core-contracts `79073e5`. module-auth is the first user.

- **A PERSON's preferred locale (D50 L2, rule localization.preference).** Hub migration 0010 adds
  `silokit_persons.preferred_locale` (canonical tag, checked in the database). `PgPersonDirectory::
  setPreferredLocale` sets or clears it on the person's behalf: Policy UPDATE on person, idempotent, Hub Audit
  recording only whether it is set. The PERSON document carries `preferred_locale` (identity 1.0.0-rc.3).
  Erasure will clear it when erasure is built. `PersonDirectoryPgTest` covers it and passes on PostgreSQL 18.
  Contracts pinned at `860f52d`; needs module-core-contracts `5bfef2b`.

- **PostgreSQL tests run (5 Dec 2026, local PostgreSQL 18): all 45 pass**, including T1.2's
  `PersonDirectoryPgTest` and `PolicyInstallationsPgTest` and the D49 change-type tests. Fixed on the
  way: `PgPolicyInstallations::reject` rejected the document before its change, so a caller refused the
  change (rejecting needs APPROVE on it) left a rejected document with a proposed change; the change is
  now rejected first. Tests: replays compared in canonical JSON (jsonb reorders keys; JSON objects are
  unordered), the Hub audit lookup reads `record -> 'resource' ->> 'id'`, Boot's test resolves package
  paths on Windows, and the sensitive-change test honours `SILOKIT_CONTRACTS_DIR`. On Windows PHP 8.2.0
  some runs exit 127 without a result; `--debug` runs complete (known, not a test failure).

- **Change types are a lookup table (D49).** Hub migration 0007 now creates `silokit_change_types`
  (seeded with the five v12.1.1 types; only a migration adds a type; none is changed or removed) and
  `silokit_changes.type` references it instead of a CHECK. 0007 was edited once, before Core's first
  release (D49): a database that already applied the old 0007 fails the Migrator's checksum and must be
  recreated. Hub migration 0009 adds `configuration` (contracts deployment 0.3.0, D48 G6), so
  module-configuration's sensitive settings can be approved. `SensitiveChanges::TYPES` gains it.
  `ChangeTypesConformanceTest` keeps the code, the contracts and the migrations' rows in step;
  `SensitiveChangesPgTest` gains the lookup table's refusals (written, not yet run against PostgreSQL).
  Contracts pinned at `dade312`.
- Tests: read the contracts checkout's commit portably, so conformance also runs on Windows.

- **Adoption track T1.2 (D38), written but not yet run against PostgreSQL:** `Postgres\PgPersonDirectory`
  (contracts `PersonDirectory`; hub migration 0008: display names, `silokit_auth_refs`, PERSONA
  attributes, Hub idempotency records committed with their effect) and `Postgres\PgPolicyInstallations`
  (contracts `PolicyInstallations`; silo migration 0005: installation records, a document reaches
  `active` only through its approved `security_policy` change). `Application::$persons`, `::$policies`.
  Core's `Event\Publisher` extends contracts `BrokerPublisher`. Integration tests
  `PersonDirectoryPgTest`, `PolicyInstallationsPgTest` written, not yet run. Needs
  module-core-contracts `3a3319e`.
- Migrator: applications migrate in their own namespace (`app:<name>`), next to `module:<name>`.
- **Sensitive changes (v12.1.1 §11.3–11.4):** `Change\SensitiveChanges`, the approval workflow and
  Core's `ApprovedChanges`. A proposal's after-state is the exact operation; the approval binds to its
  digest. Validation must pass, the approver is never the proposer, execution re-checks the digest,
  and every step is authorized and audited (each step written before it is audited). Hub migration
  0007, with lifecycle, immutable proposals and approval binding enforced in the database (NULL-safe).
  Booted applications get it as `Application::$changes`; modules as `Services::approvedChanges()`.
- **Boot (D36):** `Boot\Boot::application($projectDir, $runtime, $clock)` reads silokit.yaml, finds the
  modules it names among Composer-installed packages declaring `extra.silokit.provider`, checks each
  manifest version against its pin, boots providers in dependency order and returns the facade. No
  hand-wiring. `Kernel::postgres` accepts a closure that builds the Registry once Core is wired.
- **Fix:** `Kernel::work()` returns one shared unit of work. It returned a new one per call, so a module
  holding one instance as its Authorization while the application ran another fell back to a separate
  session and was denied.
- `PgAuditWriter` takes the Silo stream's lock and waits at most 5 s (`lock_timeout`): a writer
  waiting on a transaction its own request holds now fails as `AUDIT_UNAVAILABLE` instead of hanging.
  Gate 2 acceptance adds Sniffer Dog freezing an account that orders too fast, with the freeze audited.
- **Gate 2 acceptance test** (`Gate2AcceptancePgTest`) with `module-security` and `module-ecommerce` as
  dev dependencies: a complete simulated sale, and partial settlement with recovery, all on PostgreSQL.
- **Fix: authorization inside a unit of work denied everything.** Core's Authorizer read Policy through
  its own transaction on the connection the work already held, so the read failed and Policy denied.
  `PgSiloWork` is now also an `Authorization`: inside a unit of work it reads Policy and audits allowed
  sensitive decisions in the work's transaction, and audits denials right after it ends.
  `Kernel::work()` wires it. Found by the Gate 2 acceptance test; module tests used a Policy double.
- Money after a restore: `SiloRestore::resumeMoney()` (new report continuing the latest, financial
  checks re-run), `RecoveryReport::continueFrom()`, `RecoveryReports::latest()`, and
  `ReportRecoveryPause` (contracts `RecoveryPause`, fails closed). Before this, money that stayed off
  after a restore had no way to resume.
- `FinancialRecovery` now comes from module-core-contracts (`SiloKit\Contracts\Recovery`), so
  `module-ecommerce` can implement it without depending on Core.
- **Fix: audit streams jammed at their tenth record.** `PgAuditLog::head()` and
  `PgHubAuditLog::head()` ordered by the text alias of `sequence`, so `'9'` sorted after `'10'`: the
  eleventh record reused sequence 10, every retry collided, and every audited action in that Silo (or
  the Hub) failed with `AUDIT_UNAVAILABLE`. Found by `module-ecommerce`'s escrow tests, the first to
  write more than ten records to one stream. Regression test writes 12 records to a Silo and the Hub.
- Module foundations for Gate 2 (D28): `PgSiloWork` implements contracts `SiloWork` (rows, Audit and
  Outbox in one Silo transaction; per-Silo audit serialization; bounded retries on 40001/40P01).
  Silo migration 0004: `silokit_protect_table()` and `silokit_unprotected_tables()`. `Migrator`
  namespaces module migrations and refuses unprotected Silo tables; `Operations::migrateSiloModule()`.
  4 PostgreSQL tests, each shown to fail with its safeguard removed.
- Resolver and Authorizer report through contracts `SecurityEvent`. The resolver reports each
  credential use (when the request carries `credentialId` and a device id) and refuses a replayed
  credential (`UNAUTHENTICATED`); Silo-access denials now carry the address (smell 1).
- **Module installation** (spec 5.5, contracts module-installation lifecycle). `Module\Installer`
  installs an exact version only, as an authorized and audited `INSTALL_MODULE` on `module`, and checks
  every contract guard: `pinned_version`, `signature` (artifact digest computed locally; provenance
  verified with Ed25519 against a trusted release key), `approved_source`, `compatible` and
  `no_cycles` (the whole module set with the candidate must pass the Registry) and
  `security_scan_passed` (our `ModuleSecurityScan` decides; the provenance claim must agree but
  never replaces it). Failures end in `rejected` with `MODULE_UNTRUSTED` or `MODULE_INCOMPATIBLE`.
  Ports: `ArtifactSource`, `ReleaseKeys`, `InstallationStore`; `Registry::entries()`.
  `Postgres\PgInstallationStore` and hub migration 0006: the database enforces the lifecycle
  (starts `requested`, contract transitions only, identity and digest fixed, never deleted), and
  `ModuleInstalled` commits with the record through the Hub outbox. 11 unit tests (all 11 guard
  mutants killed) and 3 integration tests; 121 tests pass on PostgreSQL 16.
- Sniffer Dog signals: the resolver rate-checks each request by address (a block verdict becomes
  `RATE_LIMITED` before resolution) and reports denied Silo access; the Authorizer reports policy
  denials. Optional `SecuritySignals`; if Sniffer Dog errors, rate checks fail open and denials stay
  denials.
- **PostgreSQL verified.** The whole suite, 17 integration tests included, passes against
  PostgreSQL 16 (100 → 103 tests). Fixed the integration harness teardown (it called `unset()` on a
  static property, so throwaway databases weren't dropped). Added integration tests for the last
  unexercised adapters (recovery storage and reports, Hub outbox and Hub receipts) and
  `scripts/test-postgres.sh`. Removed every "UNTESTED" marker. Earlier entries below that say
  "written, not yet run" are superseded by this.

- Policy engine (deny by default, Silo-bound, strict conditions, service principals by id), passing
  the contracts 0.2.0 policy-evaluation vectors.
- Authorizer: audits denials and sensitive allows; fails closed when audit is unavailable.
- Module Registry: manifest validation, Core/contracts/dependency constraints, cycle detection,
  mandatory and money-enforcement checks.
- SiloKit facade: `extension()` and read-only aliases (D6).
- Silo resolver with Hub ports (membership, service principals, Silo registry, placements) and the
  F7 60-second membership cache.
- Idempotent executor with result envelopes and no-effect failures.
- Audit recorder: contract records, hash chain, sequence-conflict retry, never-log redaction.
- Authorizer records `success`/`denied` with the policy decision and version.
- 30 tests on PHP 8.2–8.4, including JSON Schema validation of audit output.
- Kernel wiring and the Gate 1 acceptance test (in-memory storage). StoredPolicy (missing or
  unavailable policy denies). Contract HTTP headers and problem+json errors. Idempotency keys
  validated against the contract pattern.
- Silo lifecycle: provisioning workflow, suspend/reactivate with control entries, F5 deletion with
  preconditions and durable tombstones, erasure, and re-application after restore. Contract guards
  enforced by `Guards`; compare-and-set with registry version; per-Silo event sequence.
- Outbox relay on a storage port (unit-tested retry, backoff, dead-letter, lease races); one relay
  for Silo and Hub outboxes via `PgOutboxStore::silo()` / `::hub()`.
- Signed audit checkpoints (Ed25519) and verification that detects a removed tail; schema-validated.
- Hub audit stream: lifecycle changes recorded atomically with the change.
- Silo restore orchestration and the recovery report (contract rule recovery.order); lifecycle
  `beginRestore` / `finishRestore` via the contract cutover transitions.
- File-based signing keys and write-once checkpoint store; `AppConfig` for `silokit.yaml`;
  `Operations` wiring; `bin/silokit` CLI; `SystemClock`; `MaintenanceTransaction` as the single
  place operations code sets the Silo context.
- The Hub connection now opens on first use, so the app boots while the Hub is briefly down.
- Event Dispatcher with atomic consumer receipts (spec 7.1 step 5); `outbox:relay-hub` CLI command.
- SiloOutboxWorker and `bin/silokit outbox:relay <SILO-ID>`: each Silo's outbox is relayed by its own
  service principal, authorized by that Silo's Policy.
- 86 runnable tests on PHP 8.2–8.4; 14 PostgreSQL tests skip locally.
- Fixed an assertion in the (unrun) idempotency integration test that compared messages instead
  of error codes and would have failed for the wrong reason.
- **Written, not yet run against PostgreSQL:** silo migration 0003 and hub migration 0005
  (consumer receipts), PgEventTransaction, consumer-receipts integration test. Earlier: hub migration 0004 (recovery reports),
  PgRecoveryStorage, PgRecoveryReports. Earlier: hub migration 0003 (Hub audit), PgHubAuditLog,
  PgOutboxStore. Earlier: hub migration 0002 (control entries, tombstones,
  workflows, legal holds, Hub outbox), PgSiloAdministration, PgSiloStorage, and a lifecycle
  integration test that uses a non-superuser maintenance role. Earlier: PgPolicyStore, PgAuditWriter, `Kernel::postgres()`,
  migration 0002 (policy documents) and a PostgreSQL Gate 1 acceptance test. Earlier: Hub and Silo migrations (forced row-level security,
  append-only audit, outbox lease token), SiloTransaction, Migrator, PgHub, PgAuditLog,
  PgIdempotencyStore, PgOutbox and OutboxRelay, plus a 10-test PostgreSQL integration suite. Only
  the Migrator's additive guard is unit-tested so far (32 tests run; 10 skip without a database).
