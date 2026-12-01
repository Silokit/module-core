# Instructions for agents

- Contracts first: `Silokit/contracts` at the commit in `contracts.lock.json`, then
  `silokit/module-core-contracts`. If code and contracts differ, the code is wrong.
- Core orchestrates; it doesn't contain module business logic (spec 22.5). Escrow, ledger and wallet
  code belong in `module-ecommerce`; Sniffer Dog belongs in `module-security`.
- Never weaken a fail-closed path: denials stay denials, and sensitive actions without audit are
  refused. The tests check both; run `composer test`.
- In-memory doubles belong in `tests/Doubles` only. Never ship one as a production store.
- Every PostgreSQL change needs an integration test, and `scripts/test-postgres.sh` must pass before
  you say it works. Unit tests with doubles don't prove SQL.
- Never edit a migration once it has been released; add a new one. (Before the first release they
  have only been applied to throwaway test databases.)
