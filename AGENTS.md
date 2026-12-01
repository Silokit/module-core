# Instructions for agents

- Contracts first: `Silokit/contracts` at the commit in `contracts.lock.json`, then
  `silokit/module-core-contracts`. If code and contracts differ, the code is wrong.
- Core orchestrates; it doesn't contain module business logic (spec 22.5). Escrow, ledger and wallet
  code belong in `module-ecommerce`; Sniffer Dog belongs in `module-security`.
- Never weaken a fail-closed path: denials stay denials, and sensitive actions without audit are
  refused. The tests check both; run `composer test`.
- Don't claim the Silo resolver, stores or outbox work until their PostgreSQL integration tests exist
  and pass.
