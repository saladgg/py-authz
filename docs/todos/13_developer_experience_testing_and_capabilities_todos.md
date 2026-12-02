# py-authz — Developer Experience, Testing & Missing Capabilities Backlog (Round 3)

Execution checklist for
[`13_developer_experience_testing_and_capabilities.md`](13_developer_experience_testing_and_capabilities.md).
IDs match that file.

> **Status (2026-12-02): fully shipped.** Tier 0 (DX3-1, DX3-2, DX3-7,
> DX3-8) and DX3-3 landed first (2026-11-25), followed by Tiers 1–2.
> Batch 5 (2026-12-02) shipped the panel UX (DX3-13 to DX3-16) and all of
> Tier 4: conditions (DX3-17), the Django/DRF/Flask/ASGI adapters
> (DX3-18), consistency/ListUsers/BatchCheck/ReadChanges (DX3-19),
> tracing (DX3-20), model tooling (DX3-21) and audit purge (DX3-22).
> Each Tier 4 item has a design note in `docs/design/`.

---

## Tier 0 — Safety nets that would have caught this round's worst bugs

- [x] **DX3-1 — Authenticated live control-plane end-to-end test**
  (operator flow plus SA flow plus cache invalidation). Land it alongside
  `10`'s Tier 0.
  `test_operator_and_service_account_flows_end_to_end` covers: a real
  Keycloak password-grant token → break-glass makes it `system#owner` →
  provision a tenant with a real store and model sync → grant a tenant
  role → a manual grant with a reason that shows up in the audit log
  when filtered by *tenant id* (`09`'s regression) → the SA flow (create,
  403 without a role, role grant by id, 200 with role and scope, 403 on a
  route outside its scopes, revoke removes its grant in the real store).
  The live fixture's truncate now also clears the control-plane tables.
  **Cache invalidation is not covered yet.** It lands with `10`'s SEC3-6,
  whose fix it would assert.
- [x] **DX3-2 — Cross-tenant 403 test parametrized over every
  tenant-scoped route.**
  Shipped: `tests/control_plane/test_cross_tenant_isolation.py` builds
  the route list from `API_ROUTERS` (8 tenant-path routes, plus query-
  and body-scoped ones), so new routes are covered automatically. An
  `acme` owner gets 403 on every `globex` route, and route bodies are
  guarded so they can't run.
- [x] **DX3-7 — Panel CI job (lint, tsc, build, audit) plus a vitest
  suite for `lib/` and the CSV export.**
  Shipped: vitest (24 tests: CSV, cookie sealing, session lifetime,
  logout origin check, security headers), `typecheck`/`test` scripts, an
  `engines` field, and a `control-panel` CI job (lint, typecheck, test,
  build, `pnpm audit --prod`). Actions are SHA-pinned.
- [x] **DX3-8 — `migrate`: no default backend; non-zero exit on an empty
  `--all-tenants`; builder tests.**
  Shipped: `--backend` (or `TENANT_STORE_BACKEND`) is required. An empty
  `--all-tenants` result raises `ConfigurationError` (non-zero exit)
  unless `--allow-empty` is passed, with a warning for `--backend
  memory`. README and help examples updated. Not done: builder tests for
  the Postgres/Redis backends.

## Tier 1 — Test-suite quality

- [x] **DX3-3 — Real signed-token JWT tests (alg none, HS256 confusion,
  iss, exp, nbf, typ).**
  Shipped with `10`'s SEC3-8:
  `tests/adapters/test_oidc_signed_tokens.py` (alg none, HS256 key
  confusion, wrong key, iss/aud/exp/nbf, missing claims, typ, azp). Also
  fixed a session-wide test hazard: `test_keycloak.py` replaced PyJWT
  with a fake whenever it was collected first.
- [x] **DX3-4 — `fail_under = 95`; cover the lifespan wiring.**
  Shipped (batch 3): `fail_under = 95`; `tests/control_plane/test_app_lifespan.py`
  runs `_wire`/`_lifespan` offline with patched stores (Redis and
  no-Redis branches, reverse teardown, cleanup after a startup failure).
  `control_plane/app.py` went from 42% to covered; total is 97%.
  Batch 4 (2026-11-27): raised to `fail_under = 100` (lines and
  branches), checked on 3.12, 3.13 and 3.14. Closing the gap found a
  real testkit bug (`InMemoryFGAClient.check()` ignored `user:*`
  wildcard tuples; fixed) and removed four unreachable fallbacks: a
  redundant `(AuthzError, …)` row in the CLI exit-code and HTTP status
  tables, a `SyncAuthz` branch in `_runner_for`, and an MRO walk in
  the testkit's relation lookup.
- [x] **DX3-5 — Injectable clock; event-driven lock and job tests.**
  Shipped (batch 3): `InMemoryCache(clock=...)`, default
  `time.monotonic`; lock renewal tests wait on an `asyncio.Event`; job
  route tests use a deadline-bounded wait (the job runs on TestClient's
  portal loop, so its task can't be awaited from the test directly).
- [x] **DX3-6 — Example import test; run selected examples in the live
  job.**
  Shipped (batch 3): `tests/test_examples.py` imports every numbered
  example; `tests/live/test_examples_live.py` runs `seed.py` then
  examples 01, 07, 08, 09, 10 and 11.

## Tier 2 — Docs and metadata accuracy

- [x] **DX3-9 — Fix the README multi-tenancy snippet and the `model_id`
  comment.**
  Shipped (batch 3): `StoreBackedResolver(PostgresTenantStore(...))`,
  and the comment says what `model_id=None` really does. ARCH3-13 (real
  per-tenant pinning) is still open.
- [x] **DX3-10 — semantic-release updates the README version; `:nf`
  version; URLs; classifier; upgrade notes in the CHANGELOG.**
  Shipped (batch 3): `version_variables` stamps the README badge and the
  `@vX.Y.Z` pin (checked against PSR 10.6.2's own replacer); `:nf`;
  URLs fixed; `Development Status :: 4 - Beta`; `docs/upgrading.md`
  holds upgrade notes, linked from the CHANGELOG.
- [x] **DX3-11 — Lower `requires-python` to 3.12 after a runtime check;
  add the matrix.**
  Shipped (batch 3): full unit suite passes on 3.12; `requires-python
  = ">=3.12"`, 3.12 added to the CI matrix and classifiers, mypy
  `python_version = "3.12"`.
- [x] **DX3-12 — README cache-key and ruff-rules corrections.**
  Shipped (batch 3): the README calls the cache key opaque and points at
  `identity_prefix()`. The ruff-rules line was already fixed by REL3-21.

## Tier 3 — Control-panel UX

- [x] **DX3-13 — Error boundaries, loading states, 401 → logout, guarded
  JSON parse.**
  Shipped (batch 5):
  - `apiFetch` wraps network failures and non-JSON bodies in `ApiError`.
  - A 401 from `/auth/me` sends the browser to `/login` with a "session
    expired" notice. Other failures in the layout reach `app/error.tsx`.
  - Error boundaries: `(app)/error.tsx` and `app/error.tsx` offer retry
    and sign-out; `global-error.tsx` covers the root layout.
  - Added `not-found.tsx` and an `(app)/loading.tsx` skeleton.
- [x] **DX3-14 — Surface API errors; real pagination and totals.**
  Shipped (batch 5):
  - `lib/load.ts` replaces `.catch(() => ({ items: [] }))`. A failure
    becomes an inline `LoadError` with a role hint on 403.
  - It calls `unstable_rethrow`, so Next's `redirect()` and its
    dynamic-rendering bailout still propagate. The old catches had
    swallowed both.
  - Every tenant store can count tenants, and the list route returns
    `total`.
  - Tenants page: offset pagination with "x–y of N".
  - Dashboard: the tenant count comes from `total`, so it is no longer
    capped at 1000.
  - Tenant pickers page through every tenant instead of stopping at 500.
  - Audit log: keyset cursors (REL3-15).
- [x] **DX3-15 — Mobile navigation sheet.**
  Shipped (batch 5): a header menu button opens `NavSidebar` in a
  left-hand Sheet below `md`, and it closes on navigation.
- [x] **DX3-16 — Label associations, `aria-current`, move `shadcn` to
  devDependencies, `engines`.**
  Shipped (batch 5):
  - Every form label is associated with its control.
  - The scopes checkbox group has a label.
  - Nav links set `aria-current="page"`.
  - `@types/node` is `^22` and `engines.node` is `>=22`, matching CI and
    the image.
  - `shadcn` was already a devDependency.

## Tier 4 — New capabilities (each needs a short design note first)

- [x] **DX3-17 — Conditions, wildcards and usersets in the modeling DSL
  and in grants.**
  Shipped (batch 5), design note
  [`docs/design/dx3-17-conditions.md`](../design/dx3-17-conditions.md).
  ARCH3-6 had already added wildcard and userset subjects (generator and
  testkit). This adds conditions:
  - `Condition(name, expression, parameters)` with typed parameters
    (`timestamp`, `list<string>`, ...). `cond.on("user")` in `subjects=`
    emits `{"type": "user", "condition": ...}` and the model's
    `conditions` block. Undeclared or conflicting conditions are
    rejected, and the validator checks condition references.
  - `Authz.grant(..., condition=cond.ref(**context))`, conditional
    entries in `grant_many`, and `ContextualTuple(condition=)`.
  - Testkit: tuples keep their condition, and strict mode matches
    `user with cond`. `condition_evaluators=` supplies Python stand-ins
    for CEL. Without one, it raises; a missing parameter is rejected
    as OpenFGA rejects it.
  - Unit tests, plus a live test against real OpenFGA.
- [x] **DX3-18 — Django/DRF, Flask and ASGI adapters on top of
  `SyncAuthz`.**
  Shipped (batch 5), design note
  [`docs/design/dx3-18-sync-adapters.md`](../design/dx3-18-sync-adapters.md):
  - `adapters/_decision.py` holds the FastAPI adapter's decision table,
    shared by every adapter: 403 denied, 401 no identity, 503 outage
    (or allow with `fail_open`), and 500 on `UpstreamRequestRejected`,
    which never fails open.
  - Django: `@require_django`, using `SyncAuthz`. DRF:
    `authz_permission(...)` builds a `BasePermission` with object-level
    and optional view-level checks, and raises 503/500 as
    `APIException`s.
  - Flask: `@require_flask`, plus `flask_check()` for `before_request`.
  - ASGI: `AuthzMiddleware(app, authz, rule)` on the async `Authz`. A
    denied websocket is closed with 1008.
  - New extras: `django`, `drf` and `flask`, kept out of `all`. Tests use
    the real frameworks and the real `SyncAuthz`.
- [x] **DX3-19 — Consistency, ListUsers, BatchCheck, Expand,
  ReadChanges.**
  Shipped (batch 5), design note
  [`docs/design/dx3-19-openfga-query-apis.md`](../design/dx3-19-openfga-query-apis.md):
  - `Consistency` enum, with a per-call `consistency=` on every read
    and client/connection defaults.
  - New client calls: `batch_check` (chunked at 50, per-item errors),
    `list_users` (subjects flattened to `user:x`, `group:g#member`,
    `user:*`) and `read_changes`.
  - `bulk_enforce`: cache first, then `batch_check`. It falls back to
    fan-out on a 404 and now returns results in input order (they used
    to come back in completion order).
  - A `HIGHER_CONSISTENCY` request skips the decision-cache read.
  - New `Authz` methods: `bulk_enforce`, `list_users`, `expand`,
    `read_changes` and `invalidate_from_changes`. `consistency=` is
    available on `enforce`, `can`, `require`, `read_tuples` and
    `SyncAuthz`.
  - The testkit implements `list_users`.
  - There is a live test for batch-check, list-users and read-changes
    (run with `make test-live`).
- [x] **DX3-20 — Optional OpenTelemetry tracing extra.**
  Shipped (batch 5), design note
  [`docs/design/dx3-20-opentelemetry.md`](../design/dx3-20-opentelemetry.md):
  - The `py-authz[otel]` extra installs `opentelemetry-api` only, and
    `py_authz/core/tracing.py` is a no-op without it.
  - Spans:
    - `py_authz.enforce`, `py_authz.bulk_enforce` and
      `py_authz.list_objects`;
    - `py_authz.cache.get` and `py_authz.cache.set`;
    - a CLIENT span per OpenFGA call, named after its route template
      (`{store_id}`).
  - Spans carry no user or object ids. A denial is not an error.
  - `traceparent` is injected into every OpenFGA request.
  - `CONTROL_PLANE_OTEL=true` instruments the API with
    `FastAPIInstrumentor`, and fails loudly if it isn't installed.
  - Tested with the SDK's in-memory exporter.
- [x] **DX3-21 — DSL output, `py-authz test`/`check`/`diff`.**
  Shipped (batch 5), design note
  [`docs/design/dx3-21-model-tooling.md`](../design/dx3-21-model-tooling.md):
  - `py_authz.modeling.dsl.to_dsl()` renders schema 1.1 JSON as DSL,
    including wildcards, usersets, conditions and nested `or`/`and`/
    `but not`. `generate-model --format dsl` uses it.
  - `py-authz test FILE...` runs `fga model test` YAML or JSON files
    (`tuples`, `tuple_file(s)`, `check`, `list_objects`, `list_users`):
    - on a real OpenFGA, with an ephemeral store per test that is
      deleted afterwards;
    - or on the strict in-memory testkit, which refuses conditions and
      in-file models instead of passing them silently.
    It exits 1 on any failure, and `--json` prints a report.
  - `py-authz check USER RELATION OBJECT` supports `--context`,
    `--contextual-tuple`, `--consistency` and `--fail-on-deny`.
  - `py-authz diff` runs `ModelLifecycle.plan()` without uploading, and
    `--exit-code` makes it fail when the model would change.
  - PyYAML joins the `cli` extra, and `all` now includes `cli`.
- [x] **DX3-22 — `py-authz audit purge`.**
  Shipped (batch 5), design note
  [`docs/design/dx3-22-audit-purge.md`](../design/dx3-22-audit-purge.md):
  - `PostgresAuditQuery.purge()` deletes oldest-first in batches of
    `DELETE ... WHERE id IN (SELECT ... LIMIT n)`, one short transaction
    each. It supports `max_batches` and `pause`. `count_before()` backs
    dry runs.
  - CLI: `py-authz audit purge --older-than 90d | --before DATE
    [--tenant] [--batch-size] [--max-batches] [--dry-run] [--yes]`.
    Like `migrate --all-tenants`, it asks for confirmation on a TTY and
    requires `--yes` without one.
  - The partitioning recipe stays in
    `audit_logs_retention.example.sql`.
  - Covered by unit tests and a live test against real Postgres.
