# py-authz — Architecture, Correctness & Code Quality Backlog (Round 3)

Execution checklist for
[`11_architecture_and_code_quality.md`](11_architecture_and_code_quality.md).
IDs match that file.

> **Status (2026-11-26):** Tier 0 shipped (ARCH3-1, ARCH3-14), plus
> ARCH3-9 from Tier 2, pulled forward to back `10`'s service-account fix.
> Tier 1 (ARCH3-2/3/4/5) shipped in the second batch (2026-11-24), along
> with ARCH3-7, ARCH3-10 and ARCH3-15. Batch 3 (2026-11-25) shipped
> ARCH3-6, ARCH3-8 and ARCH3-17. Batch 4 (2026-11-26) shipped ARCH3-16.
> Batch 5 (2026-12-02) shipped the Tier 3 refactors (ARCH3-11/12/13)
> and ARCH3-18. **Nothing left open.**

---

## Tier 0 — Packaging (ship first, before any PyPI publish) ✅

- [x] **ARCH3-1 — Move user-facing extras to
  `[project.optional-dependencies]`.** Keep `test`/`dev` as dependency
  groups that include them. Add a CI step: `uv build` and then assert
  that `Provides-Extra:` lines for every extra are present in the wheel
  `METADATA`.
  Shipped: `fastapi`, `redis`, `postgres`, `keycloak`, `cli`, `all` and
  `control-plane` are real extras. `all`/`control-plane` self-reference
  (`py-authz[fastapi,redis,postgres,keycloak]`), and the `test` group
  pulls `py-authz[all,control-plane]`. New `make check-dist` (wired into
  CI) builds the wheel and runs `scripts/check_dist.py`, which fails if
  any declared extra is missing from `Provides-Extra`, if `openfga-sdk`
  reappears as a runtime dependency, or if `py.typed` or the SQL files
  stop shipping. Confirmed: the built wheel now lists all 7 extras.
  `make install-control-plane` and `examples/README.md` switched from
  `--group` to `--extra`.
- [x] **ARCH3-14 — Drop the unused `openfga-sdk`; declare `anyio` in
  core.** Update the README's "minimal core" line.
  Shipped: the core is now `httpx`, `attrs`, `anyio`. `uv lock` dropped
  aiohttp, yarl, propcache, python-dateutil, six and friends. README,
  `docs/architecture.md` and `docs/getting_started.md` updated. The
  `cli` extra is kept as an empty alias so existing install commands
  still work.

## Tier 1 — Authorization-semantics correctness ✅

- [x] **ARCH3-4 — `subjects=[]` means "no direct subjects".** Emit no
  `this` branch. Changelog note: intersection/exclude relations stop
  being directly grantable when declared that way.
  Shipped:
  - An explicit `subjects=[]` is honoured.
  - A relation defined by `intersection` (like `from_parent` before it)
    now defaults to no direct subjects. **Behaviour change:** add
    `subjects=["user"]` to keep an intersection relation directly
    grantable. `exclude` keeps the `["user"]` default, since it's
    normally layered on a directly-granted base.
  - A relation nothing can hold (`subjects=[]` and no rewrite) now
    raises `ModelValidationError` at generation time, instead of
    emitting an empty rewrite OpenFGA rejects.
  - Two tests that worked around the old bug by assigning `.subjects`
    directly were cleaned up.
- [x] **ARCH3-3 — Diff compares `conditions` and preserves `wildcard`.**
  Strip only the known server defaults. Regression tests for both cases.
  Shipped: `conditions` is added to `SCHEMA_FIELDS`, and `wildcard` to
  `_PRESERVE_EVEN_IF_EMPTY`. The generic zero-value stripping was kept
  rather than swapped for an allow-list: it's applied symmetrically to
  both sides, so only semantically meaningful empties needed
  protecting. Absent and empty `conditions` still compare equal.
  Verified against a real OpenFGA: a wildcard model round-trips as
  equal, and a second sync reuses the model instead of re-uploading. All
  36 live tests still pass.
- [x] **ARCH3-2 — `SyncAuthz` with one long-lived background loop;
  decorator delegates to it.** Regression test with the real
  `OpenFGAClient` and `httpx.MockTransport`, called ≥ 3 times.
  Shipped:
  - New `py_authz/sync.py` with `SyncAuthz`: one event loop on a daemon
    thread and `run_coroutine_threadsafe`. Thread-safe, with a per-call
    timeout, and closes idempotently (also as a context manager). It
    exposes typed `can`/`require` plus every other `Authz` coroutine
    method via `__getattr__`. Exported from `py_authz`.
  - The decorator keeps the anyio-worker fast path. Otherwise it uses
    one shared `SyncAuthz` per wrapped `Authz` (weakly keyed), and also
    accepts a `SyncAuthz` directly.
  - The regression test uses a real local HTTP server rather than
    `MockTransport`, because only a real socket reproduces the
    loop-bound pool failure. Five sequential calls fail on the old code
    and pass now. Also added: a 40-call, 8-thread concurrency test and a
    closed-state test.
  - README gained a "Synchronous Code" section.
- [x] **ARCH3-5 — `enforce()` normalizes `ResourceModel` instances.**
  `Authz.enforce()` passes `resource` through `_to_resource()`, so
  `require()` and string-action `can()` get it too; the signatures now
  say `Resource | ResourceModel`. Regression test under strict mode
  covers all three.

## Tier 2 — Error model and upstream semantics

- [x] **ARCH3-7 — Distinguish upstream 4xx (→ 400/409) from 5xx and
  transport errors (→ 503).**
  Shipped: new `UpstreamRequestRejected(InvalidAuthzRequest)` for
  OpenFGA 400/404/409/422, carrying `status_code` and OpenFGA's
  `message`; the control plane maps it to 400. **Security side effect
  fixed:** the FastAPI adapter now fails closed with a 500 on it even
  when `fail_open=True` — before, a misconfigured relation let requests
  through. The strict testkit raises it too. Verified against real
  OpenFGA (`invalid relation: relation 'doc#nope' not found`).
- [x] **ARCH3-10 — Idempotent writes (`on_duplicate`/`on_missing`
  ignore).** Ship with `12`'s REL3-6.
  Shipped: writes send `on_duplicate`/`on_missing: "ignore"` (verified
  on OpenFGA v1.19: duplicate grant and missing revoke both succeed);
  `idempotent_writes=False` for older servers. `delete_store` treats a
  404 as done.
- [x] **ARCH3-9 — Testkit looks relations up by `.name`; add
  `strict=True`; use strict mode in control-plane tests.** Expect this to
  surface `10`'s SEC3-3 in unit tests. That's the point.
  Shipped:
  - `_lookup_relation` matches on `Relation.name` (walking the MRO).
  - `InMemoryFGAClient(strict=True)` and `make_fake_authz(strict=True)`
    reject, with `ExternalServiceError` (the same class the real client
    raises on a 400):
    - an unknown user or object type, or an unknown relation;
    - a subject type the relation doesn't allow (handles `type:*` and
      `type#rel` forms);
    - duplicate writes;
    - deletes of tuples that don't exist.
  - Write batches are validated atomically.
  - All six control-plane RBAC fixtures now use strict mode with the
    full `RBAC_MODELS`.
  - Confirmed strict mode rejects the pre-fix `service:` principal with
    "type 'service' not found". Non-strict stays permissive for backwards
    compatibility. Seven new tests in `tests/test_testkit.py`.
- [x] **ARCH3-6 — Validator: tupleset, subject-type and duplicate-type
  checks; generator parses `type#relation` and `type:*`.**
  Shipped (batch 3): `parse_subject()` emits usersets and wildcards; the
  generator stops duplicating `user` and rejects two models sharing a
  type. The validator checks duplicate types, tupleset relations (at any
  depth in the rewrite), the computed relation on the tupleset's subject
  types, and subject types/userset relations. A wildcard+userset model
  was confirmed accepted by real OpenFGA. Tests also gained an autouse
  fixture that restores the global model registry after each test.
- [x] **ARCH3-8 — Real `explain()` via `/expand`, or document it as
  check-only.**
  Shipped (batch 3): `OpenFGAClient.expand()` plus `explain()`, which
  walks `/expand` trees (`clients/expand_path.py`, bounded depth and call
  budget) and returns the userset chain, surfaced as
  `AuthzExplanation.path`. Live test against real OpenFGA covers
  computed → parent → userset routes and a wildcard; example 07 prints a
  real path. `/expand` doesn't evaluate conditions; documented.

## Tier 3 — Structural refactors (each its own PR)

- [x] **ARCH3-11 — `OpenFGAConnection` (shared pool, credentials,
  timeouts, retries) plus `with_store()` views; eviction no longer closes
  shared state.** Unblocks `10`'s SEC3-5.
  Shipped (batch 5): `OpenFGAConnection` owns one `httpx.AsyncClient` with
  its credentials, timeouts, retries and list-objects limits.
  `.client(store_id, model_id)` returns a non-owning `with_store()` view.
  `aclose()` on a view is a no-op, so evicting a tenant from
  `MultiTenantAuthz` only flushes its audit writes. `TenantManager`,
  `MigrationManager`, `MultiTenantAuthz`, the CLI and the control plane
  each take one connection (the control plane shares it, and reuses it
  for the RBAC store when URL and credentials match).
- [x] **ARCH3-12 — A single `ModelLifecycle` service used by the CLI,
  `TenantManager`, `MigrationManager` and the control-plane routes;
  validator on; cache invalidation after sync.**
  Shipped (batch 5): `core/model_lifecycle.py` provides `build()`,
  `plan()` (dry run) and `sync()`. `sync()` validates the model
  (`DefaultModelValidator`, now on by default), uploads only on change
  or `force`, sets `client.model_id`, records the registry pin and a
  model version, and purges the store's cached decisions
  (`delete_by_prefix(f"{store_id}:")`). `ModelSync`, the CLI, both
  managers, the control-plane model routes (including rollback) and
  the RBAC-model sync all delegate to it. `Authz.sync_model()` purges
  its engine cache via the new `AuthzEngine.purge_cache()`.
- [x] **ARCH3-13 — Make `ModelRegistry` real (per-tenant model pinning)
  or remove it, along with `MultiTenantAuthz(model_id=)`; fix the
  README.**
  Shipped (batch 5), the "make it real" option: `MultiTenantAuthz(
  model_registry=...)` pins each tenant's client to its registered model
  ID and refreshes the pin every `pin_refresh_interval` seconds (60 by
  default). If a refresh fails, the error is logged and the last pin is
  kept. Every sync records the pin, unchanged syncs included.
  `MultiTenantAuthz(model_id=)` is deprecated (`DeprecationWarning`). The
  README multi-tenancy snippet now shows the connection and the
  registry.
- [x] **ARCH3-15 — Fold into `12`'s REL3-7.**
  Done with `12`'s REL3-7: `/readyz` probes the product OpenFGA (and the
  RBAC one when it's a different URL) through dedicated no-retry probe
  clients. The misnamed `product_fga_client` state and dependency are
  gone.

## Tier 4 — Polish

- [x] **ARCH3-16 — Record both `tenant_id` and `store_id` on audit
  events** (migration `0009`).
  Shipped (batch 4): `AuthzEngine(tenant_id=...)`, set by
  `MultiTenantAuthz`; `AuditEvent.tenant_id` is the tenant and the new
  `AuditEvent.store_id` the store. Migration `0009` adds the nullable
  column (catalog-only, 5 s `lock_timeout`). Pre-0009 rows keep the
  store id in `tenant_id`: `PostgresAuditQuery(legacy_store_id=)`
  matches them, and `audit_logs_backfill_0009.example.sql` rewrites them
  on request. `GET /audit-logs?tenant_id=` no longer 404s for an unknown
  tenant, so a deprovisioned tenant's history stays readable. Live test
  covers an unversioned pre-0009 database upgraded in place.
- [x] **ARCH3-17 — Boundary cleanups** (public
  `write_authorization_model`, move `load_module`, drop `TupleRef`
  duck-typing, `reason`/`actor` on bulk operations, richer `__init__`
  exports plus `__version__`, split `migrate_command`).
  Shipped (batch 3): `grant_many`/`revoke_many` take `reason`/`actor`;
  `load_module` lives in `py_authz.utils.modules` (old import aliased);
  routes pass `TupleRef.to_resource()`; the package root exports
  `MultiTenantAuthz`, `AuthzExplanation`, the exceptions and
  `__version__`; `migrate_command` is split into per-step helpers, and
  the Postgres builder no longer leaks a pool when the second connect
  fails.
- [x] **ARCH3-18 — Panel: generated types from OpenAPI response models;
  reads off Server Actions; no raw error messages to the browser.**
  Shipped (batch 5):
  - All control-plane routes declare a pydantic `response_model`
    (`control_plane/responses.py`).
  - `scripts/export_openapi.py` writes `control-panel/openapi.json`, and
    `pnpm gen:types` (openapi-typescript) turns it into
    `src/lib/api-schema.ts`. `lib/types.ts` is now aliases over the
    generated types.
  - `make openapi` regenerates both files. `make openapi-check`,
    `make panel-types-check` and two CI steps fail when either is
    stale.
  - Job polling, role listing and tuple reads go through Route Handlers
    (`app/api/migrations/[jobId]`, `app/api/roles`,
    `app/api/tenants/[tenantId]/tuples`) instead of Server Actions.
  - `run()` and the read proxies send only 4xx API details to the
    browser. Network errors and 5xx bodies are logged and replaced
    (`lib/errors.ts`).
