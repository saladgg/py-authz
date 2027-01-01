# Architecture

A deeper look at how py-authz is put together, how a request flows through
it, and where each extension point plugs in. The root README has a high-level
diagram; this doc is for readers who want to understand or extend the library.

---

## Design goals

1. **Framework-agnostic core.** Nothing under `py_authz/core/`, `py_authz/clients/`,
   or `py_authz/modeling/` imports a web framework. Web integrations live in
   `adapters/` and are pulled in lazily.
2. **Async-first.** `Authz` methods are coroutines and run on the caller's
   event loop. Synchronous code uses `SyncAuthz`, which runs them on one
   background loop of its own.
3. **Minimal core deps.** `httpx`, `attrs`, `anyio`. Anything else —
   FastAPI, Redis, Postgres, Keycloak JWT — is an optional extra and is
   guarded by `utils/deps.py`.
4. **Explicit over implicit.** No globals for the engine, no thread-locals for
   the user. Pass the `Authz` instance around; carry `Identity` on
   `request.state` for HTTP. Configuration is code-first, too: there's no
   library-wide settings object or env-var-driven construction path —
   you build `OpenFGAClient`/`AuthzEngine`/etc. explicitly with whatever
   values you resolve yourself. The one exception is the CLI
   (`cli/config.py:get_env`), which is a standalone process, not a
   library import into a host app that already owns its own
   configuration story.
5. **Safe defaults, pluggable everything.** The cache, the tenant store, the
   JWT validator, the user getter — all swappable.

---

## Layers

```
┌─────────────────────────────────────────────────┐
│  control_plane/  optional management API        │  ← built on everything below
├─────────────────────────────────────────────────┤
│  adapters/     FastAPI, Django, DRF, Flask,     │
│                ASGI, OIDC/Keycloak              │
│  cli/          the py-authz command             │
│  sync.py       SyncAuthz                        │
│  api.py        Authz, MultiTenantAuthz          │  ← public surface
├─────────────────────────────────────────────────┤
│  core/         AuthzEngine, tenant manager,     │
│                model lifecycle, migrations,     │  ← orchestration
│                locks, exceptions, context,      │
│                metrics, tracing                 │
├─────────────────────────────────────────────────┤
│  modeling/     ResourceModel, Relation,         │  ← declarative schema
│                Condition, registry, generator   │
│  validation/   model checks before upload       │
├─────────────────────────────────────────────────┤
│  clients/      OpenFGAClient, OpenFGAConnection │  ← transport
│                (httpx + retries), credentials   │
├─────────────────────────────────────────────────┤
│  cache/        BaseCache, InMemoryCache,        │
│                RedisCache                       │
│  storage/      TenantStore, ModelRegistry       │  ← pluggable side-effects
│                (Postgres, Redis, hybrid)        │
│  audit/        AuditEvent, Postgres and         │
│                batching loggers                 │
└─────────────────────────────────────────────────┘
```

Dependencies flow downward only. `adapters/` imports `api.py`; `api.py`
imports `core/`; nothing in `core/` imports `adapters/`.

---

## Request lifecycle: a single `enforce` call

```
Authz.enforce(action, user, resource)
    │
    ├─ build AuthzRequest(identity, action, resource, context)
    │
    └→ AuthzEngine.enforce(request)
            │
            ├─ validate request (identity.id, action, resource.type/id)
            │
            ├─ cache.get(key)                             ← optional
            │     ├── hit? log, count, audit + return
            │     └── cache down? carry on without it
            │
            ├─ cache.version()                            ← before asking OpenFGA
            │
            ├─ fga_client.check(user, relation, object)   ← POST /stores/{id}/check,
            │                                               shared by identical checks
            │                                               already in flight
            │
            ├─ cache.set_if_version(key, allowed, …)      ← not stored if something was
            │                                               invalidated meanwhile
            │
            ├─ structured log (request_id, tenant, user, relation, resource,
            │                  allowed, cache_hit, latency_ms)
            │
            ├─ dispatch audit_logger.log(event) as a          ← optional,
            │  background task (fire-and-forget; failures         backgrounded
            │  are caught and logged, never affect the result)
            │
            └─ raise AuthorizationDenied if !allowed and raise_on_denied
                else return allowed
```

Checks that carry `context` or contextual tuples skip the cache both ways.

The cache key comes from `AuthzRequest.cache_key()`, prefixed with the engine's
`cache_namespace` (the store id, under `MultiTenantAuthz`). Each field is
length-prefixed so that different requests can't collide. Treat the format as
opaque, and use `AuthzEngine.invalidate(request)` and the methods under
[Invalidation](#invalidation) rather than building keys.

---

## The modeling layer

`ResourceModel` uses a metaclass (`ResourceModelMeta`) to bind every
`Relation` attribute back to its owning class. That's what lets
`Document.editor` know it belongs to `Document`, so typed checks like
`authz.can(Document.editor, alice, doc)` work.

The metaclass does **not** auto-register the class itself — you must call
`registry.register(YourModel)`. This is intentional: tests often define
throwaway models that shouldn't pollute the global registry.

`OpenFGAModelGenerator.generate()` walks the registry and emits the OpenFGA
v1.1 JSON schema (`modeling/dsl.py` renders it as DSL). `ModelSync.sync()` wraps it:

1. Generate local model.
2. Fetch current model from OpenFGA via `get_latest_model()`.
3. Normalize both with `ModelDiffer` (handles field ordering).
4. If equal and not `force=True`, return the existing `model_id`.
5. Otherwise POST the new model and return the fresh `model_id`.

This keeps deploy-time sync cheap and idempotent: running it on every
rollout is the intended pattern.

`Authz.sync_model()`, the CLI, `TenantManager`, `MigrationManager` and the
control plane go through `ModelLifecycle`, which adds validation before the
upload, records the model id if it has a registry, and purges that store's
cached decisions after a change.

---

## OpenFGA client

`OpenFGAClient` is intentionally thin:

| Method | Endpoint |
| --- | --- |
| `check(user, relation, object)` | `POST /stores/{store_id}/check` |
| `batch_check(checks)` | `POST /stores/{store_id}/batch-check` |
| `list_objects(...)`, `list_users(...)` | `POST /stores/{store_id}/list-objects`, `…/list-users` |
| `expand(...)`, `explain(...)` | `POST /stores/{store_id}/expand` |
| `write_tuples(writes, deletes=None)` | `POST /stores/{store_id}/write`, in chunks of 100 |
| `read_tuples(...)`, `read_changes(...)` | `POST /stores/{store_id}/read`, `GET …/changes` |
| `get_latest_model()`, `write_authorization_model(model)` | `GET` / `POST /stores/{store_id}/authorization-models` |
| `create_store(name)`, `delete_store(store_id)` | `POST /stores`, `DELETE /stores/{store_id}` |
| `ping()` | `GET /healthz` |
| `aclose()` | closes the underlying `httpx.AsyncClient` |

To talk to many stores on one server, create an `OpenFGAConnection` and call
`connection.client(store_id)`: every client shares its HTTP pool, credentials
and retry policy. Credentials (a preshared key or OIDC client credentials) are in
`clients/openfga_auth.py`.

Retries are bounded (`max_retries`) with jittered exponential backoff. Every
call retries failures where the request never reached the server. Only calls that
are safe to repeat also retry 429/502/503/504 responses and (apart from the slow
list queries) read timeouts, because a repeated write could be applied twice.
What's left maps to domain exceptions, so callers don't need to know about `httpx`: `ServiceTimeout`,
`ServiceUnavailable`, `ExternalServiceError`, or `UpstreamRequestRejected` when
OpenFGA refuses the request itself (400/404/409/422).

`store_id` and `model_id` are mutable attributes — `TenantManager` relies on
that to create a store, then point the same client at it for model sync.

---

## Caching

`BaseCache` is a small ABC. Four async methods are required: `get`, `set`,
`delete` and `clear`.

| Implementation | When to use |
| --- | --- |
| `InMemoryCache` | dev, tests, or a single-worker process. TTL-based, holds up to 10,000 entries by default. |
| `RedisCache` | multi-worker or multi-instance deployments. Prefixed keys (`py_authz:` by default), TTL via Redis `EX`. |

The rest is optional, but worth implementing in your own cache:

| Methods | What they give you |
| --- | --- |
| `version`, `set_if_version` | Revokes that can't be undone by a check in progress on another process (see below). |
| `get_many`, `set_many_if_version` | One round trip per `bulk_enforce` instead of one per check. |
| `delete_by_prefix` | Dropping one user's or one store's entries. Without it, those invalidations clear the whole cache. |

### Invalidation

`Authz.grant`, `revoke`, `grant_many` and `revoke_many` invalidate the entry for
the relation they wrote. For anything wider:

| Situation | Use |
| --- | --- |
| Relations implied by the one written (`owner` → `viewer`) | `AuthzEngine(invalidate_identity_on_write=True)` drops all of that user's entries. Costs a key scan per write on Redis. |
| Tuples written by another system | `Authz.invalidate_from_changes(token)` on a timer, which follows OpenFGA's change log. |
| One request, one user, everything | `AuthzEngine.invalidate(request)`, `invalidate_identity(id)`, `purge_cache()`. |

Every invalidation also changes the cache's `version()`. The engine reads it
before asking OpenFGA and stores the answer with `set_if_version()`, so a
check that started before a revoke and finished after it is not cached. On
Redis the version is shared, which covers the other replicas.

`grant`/`revoke` don't fail if the cache does: the write has already
happened. The invalidation is logged (`cache_invalidation_failed`), counted
(`authz_cache_invalidation_failed_total`) and retried for about 30 seconds.
Until then an old decision can be served, at most for `cache_ttl`. Model
changes and tenant deletion treat a failing cache the same way.

After three failures in a row the engine stops using the cache and tries it
again every five seconds (`cache_suspended`, `authz_cache_suspended_total`),
so a cache that hangs doesn't add its timeout to every check. Invalidations
are still attempted. Pass `cache_breaker=CircuitBreaker(...)` to change this.

---

## Extension points

### `TenantResolver` + `TenantStore` + `TenantManager`

Multi-tenant mode separates three responsibilities:

- **`TenantResolver`** — given a `tenant_id`, return the OpenFGA `store_id`.
  `StaticTenantResolver` is a dict for tests; in production wrap your
  `TenantStore` in `StoreBackedResolver` so resolution is DB-backed.
- **`TenantStore`** — persistence for tenant → store mappings. Ships as
  `PostgresTenantStore`, `RedisTenantStore`, `HybridTenantStore` (Redis in
  front of Postgres) and, for tests, `InMemoryTenantStore`.
- **`TenantManager`** — provisions a new tenant atomically: create OpenFGA
  store → sync model → write mapping. Accepts an optional `lock_manager` so
  two concurrent requests for the same new tenant don't race; see
  `core/locks.py` for the distributed-lock interface.

`MultiTenantAuthz.for_tenant(tenant_id)` first consults the resolver; if it
raises `TenantNotFoundError`, and a `tenant_manager` is configured, the manager provisions the
tenant. The returned `Authz` is cached per tenant on the `MultiTenantAuthz`
instance.

### `KeycloakJWTValidator.to_identity`

`KeycloakJWTValidator` is `OIDCJWTValidator` with Keycloak's JWKS address filled
in; use the latter for other providers. Override `to_identity` when your OpenFGA user strings don't match the JWT `sub` claim:

```python
class AppValidator(KeycloakJWTValidator):
    def to_identity(self, payload):
        return Identity(id=f"user:{payload['preferred_username']}")
```

### FastAPI `user_getter` / `resource_getter`

`require_fastapi` and `require_dependency` both accept these hooks. `user_getter`
defaults to `request.state.user` (set by the Keycloak middleware or your
own auth middleware). `resource_getter` has no default: it receives the
request and the path parameters and returns the resource. The Django, DRF and
Flask adapters have the same hooks.

### Audit logging

Pass an `audit_logger` to `AuthzEngine`. It must expose an async `log(event)`
method receiving an `AuditEvent` (see `audit/types.py`). The engine dispatches
it as a background task after every decision — the write is never awaited
inline, so a slow or unhealthy audit sink adds no latency to (and cannot
fail) the authorization decision itself; failures inside `log()` are caught
and logged, never raised back to the caller. Call
`AuthzEngine.flush_audit_logs()` if you need to await any in-flight writes
(e.g. in tests, or before process shutdown) — a process that exits
immediately after its last `enforce()` call may otherwise drop the final
write(s).

`audit/` has `PostgresAuditLogger`, and `BatchingAuditLogger` to put in front of
it: a queue written in batches, for busy services. Delivery is best-effort.
Dropped and failed events are counted (see [Observability](#observability)).

---

## Beyond a single check

- **`AuthzEngine.explain(request) -> AuthzExplanation`** — returns
  `allowed` (from a real `/check`), a human-readable `reason`, and, when
  access is granted, a `path`: the chain of usersets that grants it, e.g.
  `["document:plan#viewer", "document:plan#editor", "folder:eng#editor",
  "user:alice"]`. `OpenFGAClient.explain()` builds it by walking
  OpenFGA's `/expand` trees (bounded depth and call count; see
  `py_authz/clients/expand_path.py`). `/expand` doesn't evaluate
  conditions, so with conditional tuples the path is the route the tuples
  allow. Denials have no path. Useful for debugging and "why can they see
  this?" UIs.
- **`Authz.bulk_enforce(checks)`** — answers what it can from the cache and sends
  the rest to OpenFGA's `/batch-check` (or concurrent `/check` calls, at most
  `concurrency=10`, on servers older than 1.8). Results are in input order, and
  a failed check is reported in its own `BulkAuthzResult.error`.
- **`Authz.list_objects / list_users / expand / read_tuples / read_changes`** —
  "what can they see?", "who can see this?", and the raw data behind both.
- **`Authz.grant / revoke / grant_many / revoke_many`** — high-level tuple
  management, backed by `OpenFGAClient.write_tuples`. No need to drop to
  raw HTTP for permission changes.

`explain` is the one that isn't on the `Authz` facade; call it on the engine.

---

## Exception hierarchy

All custom exceptions inherit from `AuthzError`:

```
AuthzError
├── AuthenticationError             — JWT/token problems
├── AuthorizationDenied             — raised by require() or raise_on_denied
├── InvalidAuthzRequest             — malformed AuthzRequest
│   └── UpstreamRequestRejected     — OpenFGA refused it (unknown relation, …)
├── ExternalServiceError            — catch-all for failing dependencies
│   ├── ServiceUnavailable          — cannot connect
│   ├── ServiceTimeout              — request timed out
│   ├── LockAcquisitionTimeout      — a provisioning lock stayed taken
│   └── IdentityProviderUnavailable — the JWKS can't be fetched
├── ConfigurationError              — missing/invalid configuration
│   └── ModelValidationError        — the authorization model is invalid
└── TenantNotFoundError             — raised by a TenantResolver for "no such
                                      tenant yet"; the only exception
                                      MultiTenantAuthz.for_tenant() treats as
                                      license to auto-provision
```

Catch `AuthzError` at framework boundaries if you want one net for every
authorization failure; catch the specific subclass if you want different
behavior per failure mode (e.g. 401 vs 403 vs 503).

---

## Observability

- **Request-id propagation.** `request_context_middleware` (FastAPI adapter)
  generates an `X-Request-ID` per request and stores it in a `contextvars`
  `ContextVar` in `core/context.py`. The engine reads that var and tags every
  log line with `request_id`.
- **Structured logs.** The engine emits one JSON log per decision with
  `event`, `request_id`, `tenant`, `user`, `relation`, `resource`, `allowed`,
  `cache_hit`, `latency_ms`. Parse it with whatever log pipeline you already
  use.
- **Metrics.** Pass `metrics=` to `AuthzEngine` (e.g. the module-level
  `core/metrics.py:metrics` singleton, or your own object implementing
  `incr(name, amount=1)`/`observe(name, value)`) and `enforce()` records
  the counters and timings below. Like `cache`/`audit_logger`, this is an
  optional, explicitly-injected dependency — nothing is recorded unless you pass
  it in. For Prometheus, pass `core/prometheus.py:PrometheusMetrics` (the
  `prometheus` extra) and serve its `render()`; names there start with
  `py_authz_`.

  | Name | Meaning |
  | --- | --- |
  | `authz_check_total`, `authz_allowed_total`, `authz_denied_total` | decisions |
  | `authz_cache_hit_total` | decisions answered from the cache |
  | `authz_check_duration_ms` | time per decision |
  | `authz_cache_invalidation_failed_total` | an invalidation failed; alert on it |
  | `authz_cache_suspended_total` | the cache kept failing and is being skipped; alert on it |
  | `authz_list_objects_truncated_total` | a `list_objects` result reached the server's cap |
  | `audit_events_dropped_total`, `audit_events_failed_total` | audit events lost |

- **Tracing.** With the `otel` extra and an OpenTelemetry SDK, checks and OpenFGA
  calls emit spans. See [Tracing in the README](../README.md#tracing).

---

## Known sharp edges

- **`store_id` and `model_id` are mutable on `OpenFGAClient`.** Convenient
  (the tenant manager relies on it) but don't share a client between tenants.
- **By default, `grant`/`revoke` invalidate only the exact relation written.**
  Granting `"owner"` leaves a cached `"viewer"` denial in place, and writes made
  by other services aren't seen at all, until `cache_ttl` runs out. See
  [Invalidation](#invalidation) for how to cover both.
- **`InMemoryTenantStore` is process-local.** Only for tests / single-box
  dev. Multi-instance deployments need a persistent store.
- **`list_objects` can be incomplete.** OpenFGA returns everything in one
  response, without a cursor, and stops at its own limits:
  `OPENFGA_LIST_OBJECTS_MAX_RESULTS` (1000 by default) and
  `OPENFGA_LIST_OBJECTS_DEADLINE` (3 s by default). The response doesn't say that
  it was cut off. The engine logs a warning and counts
  `authz_list_objects_truncated_total` when a result reaches the first limit; if
  you change that limit, pass the same value as
  `OpenFGAClient(list_objects_max_results=...)`. A result cut off by the deadline
  can't be detected. So use it for "which of my dozens of projects can this user
  see". For large sets, page through your own table and check each page with
  `bulk_enforce`.
- **The library doesn't rate-limit its own outbound calls.** Nothing
  throttles calls into OpenFGA's `check`/`list-objects` endpoints or a
  JWKS endpoint on the library side — that's your host app's job (a
  reverse proxy, an API gateway, or a request-level limiter in front of
  routes that trigger authz checks). The one piece of rate-limiting the
  library does own is narrow and specific: `KeycloakJWTValidator`/
  `OIDCJWTValidator`'s `jwks_refresh_cooldown` caps how often an
  unrecognized `kid` can force a JWKS refetch (see SEC-1) — that's a
  self-protection mechanism for one internal code path, not a general
  rate-limiting feature. After a failed fetch they also fail at once for
  five seconds instead of waiting for another timeout. (The control-plane
  API does limit its callers; see `docs/control_plane.md` §10.)
