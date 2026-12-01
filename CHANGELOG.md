# Changelog

## Unreleased (0.1.0-dev)

- Policy engine (deny by default, Silo-bound, strict conditions, service principals by id), passing
  the contracts 0.2.0 policy-evaluation vectors.
- Authorizer: audits denials and sensitive allows; fails closed when audit is unavailable.
- Module Registry: manifest validation, Core/contracts/dependency constraints, cycle detection,
  mandatory and money-enforcement checks.
- SiloKit facade: `extension()` and read-only aliases (D6).
- 13 tests on PHP 8.2–8.4.
