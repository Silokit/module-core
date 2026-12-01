---
name: silokit-module-core
description: Use when an application boots SiloKit, authorizes an action, or reaches an optional module through the facade.
---

1. Import only `SiloKit\Core\SiloKit`. Reach optional modules with `$kit->extension('name')` (or the
   `$kit->name` alias). Catch `ModuleNotInstalled`; never install modules from application code.
2. Authorize every business action through `Authorizer::authorize()`. Pass `sensitive: true` for
   money, Policy, secrets, domain and deploy actions. Don't call the PolicyEngine directly from
   business code, because then denials go unaudited.
3. Put conditions on rules (ownership, state). A role alone is never enough for money.
4. Never build a `SiloContext` from request input. Only the Silo resolver creates one.
