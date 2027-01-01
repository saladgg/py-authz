# Upgrading

What you have to do, or should know, when moving between releases.
`CHANGELOG.md` lists every change; this page lists only the ones that can
break or surprise an existing deployment. Newest first.

## Unreleased

- **Keycloak 26.8.2 and later refuse the onboarding client with 401** until
  you add the `kc-admin-api` client scope to it. Do that as part of the
  Keycloak upgrade. The bundled dev realm has it.
- **The dev stack moves to Keycloak 26.8.4, OpenFGA 1.23.1, Redis 8.12.2 and
  Postgres 16.16.** The next `make services-up` recreates the containers and
  discards the dev Keycloak's data. Postgres keeps its data.
- **Python 3.15 is supported and recommended**, and is what the reference API
  image runs on. 3.12 is still the minimum.
- **The control panel needs Node 26** (also in its reference image) and is
  built with pnpm 12.

## 2.5.0

- **The dev realm asks for a two-factor code.** Scripts that use its password
  grant must send `totp` (`scripts/totp.py` prints it). Your own realm isn't
  affected; see `docs/control_plane.md` §9 to turn it on there.
- **Revokes can no longer be undone by a check already in progress.**
  `RedisCache` now needs a client with `eval` (Lua scripts) and keeps one
  extra key, `version:<prefix>`. If you restrict Redis by ACL, allow both.
  Upgrade every replica: older ones don't take part.
- **`grant`/`revoke` no longer raise when only the cache fails.** The error
  is logged and the invalidation retried. Alert on
  `authz_cache_invalidation_failed_total`.
- **`invalidate_from_changes()` drops all entries when a changed tuple's
  subject isn't a `user:` or `service_account:`.** Set
  `AuthzEngine(principal_types=...)` if yours have other types.
- **The control plane answers 413 to bodies over 2 MiB.** Change it with
  `CONTROL_PLANE_MAX_BODY_BYTES`.
- **On Redis Cluster, give `RedisCache` a hash tag as its prefix**, such as
  `prefix="{py_authz}:"`. Its scripts and bulk reads use several keys at
  once, and those must be in the same slot.
- **`bulk_enforce()` sends identical requests in a batch to OpenFGA once**,
  and reads and writes the cache in one round trip each. A custom cache can
  do the same by overriding `get_many()` and `set_many_if_version()`.
- **Starting a migration answers 409** while an unfinished one covers any of
  the same tenants.
- **The control plane limits requests** and answers 429 with `Retry-After`:
  1200 a minute per operator or service account, of which 60 may start
  heavy work (creating tenants, for example). Scripts that do more should
  wait and retry, or raise `CONTROL_PLANE_REQUESTS_PER_MINUTE` and
  `CONTROL_PLANE_EXPENSIVE_REQUESTS_PER_MINUTE`.
- **A Redis outage no longer stops service accounts from signing in.**
  `RedisRateLimiter` now needs a client with `eval`, like `RedisCache`.
- **A cache that keeps failing is skipped** and tried again every five
  seconds. Alert on `authz_cache_suspended_total`.
- **A model change or tenant deletion no longer fails when only the cache
  does.** Deletion reports it in `warnings`.
- **After a failed JWKS fetch, sign-in fails at once for five seconds**
  instead of each request waiting for its own timeout.
- **`MultiTenantAuthz` takes `cache_ttl`, `invalidate_identity_on_write`
  and `principal_types`.** The control plane now turns on the second.
- **The control panel gives up on the API** after 10 seconds when reading
  and 60 when changing something.

## 2.4.0

- **Tenant onboarding from a template** (CP-20), at `/api/v1/onboarding`
  and in the control panel. The `control-plane` extra now needs `pyyaml`.
  It works for OpenFGA straight away; to create Keycloak users, groups and
  roles too, set `CONTROL_PLANE_KEYCLOAK_CLIENT_ID` and `_SECRET` (see
  `docs/control_plane.md` §9).
- **`POST /tenants` makes the caller `admin` of the tenant it creates.**
  Nothing is granted if the tenant already exists.
- **`DELETE /tenants/{tenant_id}` deletes the tenant's Keycloak groups and
  roles** that onboarding created, if Keycloak is connected. Accounts are
  kept. The response has new `keycloak_removed` and `warnings` fields.
- **Failed migrations no longer return the raw exception text**, only a
  message that is safe to show. The full error is in the API's log.
- **A login theme for Keycloak** is in `docker/keycloak/themes/py-authz`,
  and the dev stack uses it. The next `docker compose up` recreates the
  dev Keycloak and discards its data (see `docs/control_plane.md` §9).
- **`GET /migrations/{job_id}` returns only migration jobs.** Onboarding
  jobs are at `/onboarding/jobs/{job_id}`.
- **`GET /auth/me` returns `email`** (null for service accounts), and
  `GET /operators` takes `limit` and `offset`.
- **`OpenFGAClient.read_tuples()` includes `condition`** on conditional
  tuples. The key is absent on others.

## 2.3.0

- **`AuthzEngine.bulk_enforce()` returns results in input order** and,
  against OpenFGA 1.8+, sends cache misses through `/batch-check`
  (DX3-19). Code that matched results back by `result.request` keeps
  working. A custom FGA client that has a `batch_check` method must
  match `OpenFGAClient.batch_check`'s signature.
- **Model validation is on by default** (ARCH3-12). Every model sync (the
  CLI, `TenantManager`, `MigrationManager`, the control plane and
  `Authz.sync_model()`) now goes through `ModelLifecycle`, which runs
  `DefaultModelValidator` before uploading. A model that OpenFGA would
  have accepted but that fails validation (an undefined relation in a
  rewrite, say) now raises `ModelValidationError`. To skip validation,
  pass `ModelLifecycle(validator=None)`. `ModelSync` keeps
  `validator=None` for compatibility. A sync that changes the model also
  purges that store's cached decisions.
- **`MultiTenantAuthz(model_id=)` is deprecated** (ARCH3-13) and warns.
  Pass `model_registry=` to pin each tenant to the model id its last sync
  recorded. Rows recorded before this release may hold stale ids (only
  changed syncs used to record them), so run `py-authz migrate` once
  before turning pinning on. The control plane keeps the registry
  current but does not pin.
- **`TenantManager` and `MigrationManager` take `connection=`** (an
  `OpenFGAConnection`) and `model_lifecycle=`; `api_url=` still works.
  Provisioning now force-syncs through `model_lifecycle` (default
  `ModelLifecycle()`), so a new tenant's store gets a validated model and
  a registry pin. A view from
  `connection.client(store_id)` doesn't close the shared pool;
  `connection.aclose()` does. Evicting a tenant from `MultiTenantAuthz`
  no longer closes an HTTP pool.
- **OpenFGA authentication** (SEC3-5). Set `FGA_API_TOKEN` or the
  `FGA_CLIENT_ID`/`FGA_CLIENT_SECRET`/`FGA_TOKEN_URL` trio (see
  `.env.example`). The control plane now logs a `SECURITY:` warning on
  boot when its RBAC store shares an **unauthenticated** OpenFGA with the
  tenant stores. Fix it by turning on OpenFGA auth or moving the RBAC
  store to a separate server (see `docs/control_plane.md` §4), or
  silence it in dev with
  `CONTROL_PLANE_ALLOW_SHARED_UNAUTHENTICATED_FGA=true`. A future major
  release may make this a startup error.
- **One shared Postgres pool in the control plane** (REL3-14).
  `CONTROL_PLANE_PG_POOL_MAX_SIZE` now caps the whole process (default
  10), not each of the eight stores. If you raised it for per-store
  headroom, recompute it: one replica now uses at most `max_size`
  connections.
- **`GET /api/v1/tenants` returns `total`** alongside `items`. Every
  control-plane response now has a declared schema in `/openapi.json`.
- **docker-compose: OpenFGA now persists to Postgres, and Postgres uses a
  named volume** (REL3-23). Data in the old anonymous volume isn't
  carried over: after `docker compose down`, re-run `examples/seed.py`
  and re-create the RBAC store. Keycloak is pinned.

## 2.2.0

- **Schema migrations are versioned** (REL3-10). `apply_schema()` records
  each file in a new `schema_migrations` table and runs it only once,
  under an advisory lock. On an existing database, the first run re-runs
  0001-0008 (all `IF NOT EXISTS`, so nothing changes) and records them.
  New: `py-authz db migrate` and `py-authz db status [--check]`. For
  production, set `CONTROL_PLANE_APPLY_SCHEMA=false` and run
  `py-authz db migrate` as a deploy step. `apply_schema()` now returns the
  versions it applied.
- **New migrations 0009 and 0010.** `0009` adds a nullable
  `audit_logs.store_id` (catalog-only, with a 5 s `lock_timeout`). `0010`
  adds `(user_id, timestamp, id)` and `(resource, timestamp, id)` indexes,
  built `CONCURRENTLY` so audit writes keep flowing. `0008` is now built
  `CONCURRENTLY` too. If you apply the files with your own tool, run
  0008 and 0010 outside a transaction, one statement at a time.
- **`AuditEvent.tenant_id` is now the tenant id; the store id moved to
  the new `AuditEvent.store_id`** (ARCH3-16). `tenant_id` used to hold the
  OpenFGA store id. Engines built by `MultiTenantAuthz` set both; a
  standalone `AuthzEngine` records `tenant_id=None` unless you pass
  `AuthzEngine(tenant_id=...)`. A custom `AuditLogger`, or anything that
  reads `audit_logs.tenant_id` directly, should switch to `store_id` where
  it meant the store. Rows written before the upgrade keep the store id in
  `tenant_id`; `GET /audit-logs?tenant_id=` still finds them, and
  `storage/sql/audit_logs_backfill_0009.example.sql` rewrites them if you
  want the columns consistent.
- **`GET /audit-logs` no longer 404s for an unknown tenant.** It returns
  that tenant id's rows, so a deprovisioned tenant's history stays
  readable. The response gains `next_cursor`; pass it back as `cursor`
  for keyset paging (REL3-15). `offset` still works, but not together
  with `cursor`. Rows include `store_id`.
- **The control plane batches audit writes** (REL3-16) through the new
  `BatchingAuditLogger`, which COPYs up to 500 events at a time.
  `PostgresAuditLogger.log()` now uses COPY too, and gains `log_many()`.
  Dropped events are counted in `audit_events_dropped_total` (queue full
  or engine backpressure) and failed writes in `audit_events_failed_total`.
  `AuthzEngine.flush_audit_logs()` also flushes a logger that has an
  async `flush()`.
- **The control plane caches RBAC decisions for 5 s** (REL3-19). A role
  grant or revoke takes effect at once on the replica that made it, and
  within `CONTROL_PLANE_RBAC_CACHE_TTL` seconds on the others. Set it to
  `0` for the old behaviour. `GET /auth/me` now records an operator's
  login at most every `CONTROL_PLANE_OPERATOR_LOGIN_INTERVAL` seconds;
  `OperatorStore.record_login()` returns `None` when it skips.
- **`AuthzEngine` takes `cache_ttl`** (default 60, unchanged) and
  `invalidate_identity_on_write`. `InMemoryCache` gains
  `delete_by_prefix()`.
- **`AuthzEngine.list_objects()` warns when a result reaches the server's
  cap** (REL3-17), and counts it in `authz_list_objects_truncated_total`.
  If your OpenFGA sets `OPENFGA_LIST_OBJECTS_MAX_RESULTS`, pass the same
  value as `OpenFGAClient(list_objects_max_results=...)`.
- **`testkit.InMemoryFGAClient` honours `user:*` wildcard tuples** in
  `check()`, as real OpenFGA does. A test that wrote a wildcard tuple and
  expected a denial was relying on the old bug.
- **New `prometheus` extra** (REL3-24, also in `all`):
  `py_authz.core.prometheus.PrometheusMetrics`. The control plane serves
  it at `/metrics` with `CONTROL_PLANE_PROMETHEUS_METRICS=true`, and now
  records request count, 5xx count and duration.

## 2.1.0

- **Model validation is stricter (ARCH3-6).** `DefaultModelValidator` (run
  by `py-authz generate-model`, `py-authz sync` and `ModelSync`) now
  rejects models that real OpenFGA would reject at upload: duplicate
  types, a `from_parent` tupleset that isn't a relation on the type, a
  computed relation that none of the tupleset's subject types define, and
  subject types (or `type#relation` usersets) the model doesn't define.
  Such a model used to fail only at upload; it now fails locally first.
- **Generator output changed for userset and wildcard subjects.**
  `Relation(subjects=["team#member"])` now emits `{"type": "team",
  "relation": "member"}` and `"user:*"` emits a wildcard. Both used to be
  emitted verbatim and rejected by OpenFGA, so no working model changes.
  A `ResourceModel` with `type = "user"` no longer produces a second
  `user` type, and two models with the same `type` are an error.
- **`Metrics.durations` values are `collections.deque`s**, not lists
  (REL3-24). Iteration, `len()` and `sum()` work as before; compare with
  `list(...)` if you compared against a list literal.
- **`InMemoryCache` TTLs use `time.monotonic()`** (DX3-5), so a wall-clock
  change no longer expires or resurrects entries.
- **Service-account lockout is per (account, client network)** (SEC3-13).
  Behind a reverse proxy, run uvicorn with `--proxy-headers
  --forwarded-allow-ips=<proxy>`, or every request looks like it comes
  from the proxy's network and the lockout behaves per account, as before.
- **`load_module` moved** to `py_authz.utils.modules`. The old
  `py_authz.cli.utils` import still works.
- **Python 3.12 is supported** (`requires-python` lowered from 3.13).
- **`project.version` is a plain PEP 440 version** (`2.0.0`, not
  `v2.0.0`). Tags stay `vX.Y.Z`.

## 2.0.0

- **`Relation(intersection=[...])` without `subjects` is no longer directly
  grantable** (ARCH3-4). Pass `subjects=["user"]` to keep the old
  behaviour. An explicit `subjects=[]` is now honoured. A relation defined
  only by `from_parent` or `intersection` has no direct subjects unless you
  pass them.
- **Service-account principals changed** from `service:<name>` to
  `service_account:<id>` (SEC3-2, SEC3-3), and scopes must be `Scope` enum
  values. Re-grant RBAC roles to existing service accounts under their new
  principal (`service_account:<id>`); grants under the old `service:`
  principal are no longer read.
- **`py-authz migrate --backend` has no default** (DX3-8). Pass `postgres`
  or `redis` (or set `TENANT_STORE_BACKEND`). `--all-tenants` that finds no
  tenants exits non-zero unless you pass `--allow-empty`.
- **The control plane's `/docs`, `/redoc` and `/openapi.json` are off by
  default** (SEC3-11). Set `CONTROL_PLANE_EXPOSE_DOCS=true` to serve them.
- **Model sync now compares conditions and wildcards** (ARCH3-3). The first
  sync after upgrading may upload a new model version for a store whose
  model only differed in those.
- **The `keycloak` extra requires `pyjwt>=2.15.0`.**

## 1.6.0

- **New Postgres tables** for the control plane: `operators`,
  `service_accounts`, `model_versions`, `control_plane_jobs`
  (`py_authz/storage/sql/0004`–`0007`), plus an index on
  `audit_logs(timestamp)` (`0008`). `apply_schema()` creates them; apply
  them out of band if you set `apply_schema_on_startup` to false.

## 1.4.0

- **The cache-key format changed** to length-prefixed fields
  (`AuthzRequest.cache_key()`), so entries written by an older version are
  never read again; they age out by TTL. Flush a shared Redis cache on
  upgrade if you'd rather not wait. The format is opaque: don't parse it.
