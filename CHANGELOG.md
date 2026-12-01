# Changelog

## Unreleased (0.1.0-dev)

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
- **Written, not yet run against PostgreSQL:** Hub and Silo migrations (forced row-level security,
  append-only audit, outbox lease token), SiloTransaction, Migrator, PgHub, PgAuditLog,
  PgIdempotencyStore, PgOutbox and OutboxRelay, plus a 10-test PostgreSQL integration suite. Only
  the Migrator's additive guard is unit-tested so far (32 tests run; 10 skip without a database).
