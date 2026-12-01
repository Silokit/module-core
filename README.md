# silokit/module-core

*Vibe it. Silo keeps it safe.*

SiloKit Core: the facade applications import, the Module Registry, and Core's Policy enforcement.
Build step 2b (spec v12.1.1 §5, §20). Its own repository under amendment v12.1.3 (D27). Depends at
build time only on [`silokit/module-core-contracts`](https://github.com/Silokit/module-core-contracts).

**Status:** 0.1.0-dev, conforming to [Silokit/contracts](https://github.com/Silokit/contracts)
**0.2.0** (pinned in `contracts.lock.json`). Not released. Not production software.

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
| `SiloKit` facade | One import; `extension()` plus read-only aliases |

## Not built yet

These need PostgreSQL integration tests (spec 14.4), so they're next once a database is available:
the Silo resolver (Hub membership, connection-pool isolation), the Audit store (hash chain,
checkpoints), the idempotency store (atomic claims), the transactional outbox, migrations, the
service provider and configuration, the Live Agent (`src/Core/Agent/`) and `bin/silokit`.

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
