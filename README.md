# py-authz

[![CI](https://github.com/saladgg/py-authz/actions/workflows/ci.yml/badge.svg)](https://github.com/saladgg/py-authz/actions/workflows/ci.yml)
[![Release](https://github.com/saladgg/py-authz/actions/workflows/release.yml/badge.svg)](https://github.com/saladgg/py-authz/actions/workflows/release.yml)
[![Python](https://img.shields.io/badge/python-3.12%20to%203.15-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/static/v1?label=version&message=2.5.0&color=blueviolet)](CHANGELOG.md)
[![Status](https://img.shields.io/badge/status-not%20yet%20on%20PyPI-lightgrey.svg)](https://github.com/saladgg/py-authz/releases)
[![OpenFGA](https://img.shields.io/badge/OpenFGA-compatible-6c5ce7.svg)](https://openfga.dev)
[![Keycloak](https://img.shields.io/badge/Keycloak-JWT-7c69ef.svg)](https://www.keycloak.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-adapter-009688.svg)](https://fastapi.tiangolo.com)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-ff69b4.svg)](https://docs.astral.sh/ruff/)
[![Type checker: mypy](https://img.shields.io/badge/type%20checker-mypy-blue.svg)](https://mypy.readthedocs.io)
[![Package manager: uv](https://img.shields.io/badge/pkg%20manager-uv-de5f7c.svg)](https://github.com/astral-sh/uv)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-fe5196.svg)](https://www.conventionalcommits.org)

**py-authz** is a framework-agnostic, async-first authorization library for Python powered by [OpenFGA](https://openfga.dev), with optional identity provider integrations (Keycloak or any OIDC provider). It provides a clean public API, a declarative modeling layer, pluggable caching and storage, optional adapters for FastAPI, Django, Flask and ASGI, audit logging, and first-class multi-tenant support.

> "Is this user allowed to do X on Y?" — in one line, anywhere in your stack.

---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quickstart](#quickstart)
- [Declarative Modeling](#declarative-modeling)
- [FastAPI Integration](#fastapi-integration)
- [Synchronous Code (Django, Flask, scripts)](#synchronous-code-django-flask-scripts)
- [Keycloak and OIDC JWT Validation](#keycloak-and-oidc-jwt-validation)
- [Caching](#caching)
- [More Queries](#more-queries)
- [Tracing](#tracing)
- [Multi-Tenancy](#multi-tenancy)
- [Control-Plane API](#control-plane-api)
- [CLI](#cli)
- [Project Layout](#project-layout)
- [Development](#development)
- [Testing](#testing)
- [Release Process](#release-process)
- [License](#license)

---

## Features

- **Async-first core** — `Authz` methods are coroutines, and `SyncAuthz` offers the same ones to synchronous code.
- **Framework-agnostic** — a minimal core (`httpx`, `attrs`, `anyio`) with optional adapters, so the library fits any web framework.
- **Declarative modeling** — define resources and relations as Python classes; the generator emits an [OpenFGA v1.1](https://openfga.dev/docs/concepts) schema for you.
- **Model sync & diff** — ships a `ModelSync` that diffs the local model against OpenFGA and uploads only when something changed.
- **Pluggable caching** — `InMemoryCache` for dev/tests, `RedisCache` for production, or roll your own via `BaseCache`.
- **Pluggable storage** — PostgreSQL and Redis backends for the tenant store and model registry.
- **Multi-tenant** — `MultiTenantAuthz` resolves tenants to OpenFGA stores and can auto-provision new tenants atomically.
- **FastAPI adapter** — `require_dependency` (Depends-style) and `require_fastapi` (decorator) plus a request-context middleware.
- **Django, DRF, Flask and ASGI adapters** — a view decorator, a DRF permission class, a Flask decorator and `before_request` check, and a plain ASGI middleware, all with the same 401/403/503/500 behaviour.
- **Keycloak and OIDC** — `KeycloakJWTValidator` and the generic `OIDCJWTValidator` fetch JWKS and validate RS256 tokens into `Identity` objects.
- **Audit logging** — optional structured audit trail of every authorization decision.
- **Retry & resilience** — transient OpenFGA errors are retried with exponential backoff, and a failing cache is skipped instead of failing checks.
- **Metrics & tracing** — optional Prometheus exporter and OpenTelemetry spans.
- **Testkit** — `make_fake_authz()` runs your models in memory, so unit tests need no OpenFGA.
- **Strong typing** — fully type-hinted (`py.typed`), with `mypy` and `ruff` enforced in CI.
- **CLI tooling** — `py-authz generate-model` (JSON or DSL), `sync`, `diff`, `check`
  and `test` (OpenFGA model-test YAML) for CI pipelines, plus `migrate`, `db` and `audit` for operations.
- **Control-plane API + web UI** — optional FastAPI service (`py_authz.control_plane`) for operating a deployment over HTTP: tenant CRUD and onboarding from a template, model sync/rollback, migrations, audit querying, service accounts, and a dogfooded operator RBAC model — plus a Next.js frontend (`control-panel/`) on top of it.

---

## Architecture

Layered design — a framework-agnostic core with optional adapters:

```
            ┌────────────────────────┐
            │  adapters/             │  ← FastAPI, Django, DRF, Flask, ASGI, OIDC/Keycloak
            └──────────┬─────────────┘
                       │
            ┌──────────▼─────────────┐
            │  Authz (public API)    │  ← enforce / can / require / grant / list / sync_model
            └──────────┬─────────────┘     (SyncAuthz wraps it for synchronous code)
                       │
            ┌──────────▼─────────────┐
            │  AuthzEngine           │  ← validate → cache? → OpenFGA → audit? → return
            └──────────┬─────────────┘
                       │
            ┌──────────▼─────────────┐
            │  OpenFGAClient (HTTP)  │
            └────────────────────────┘

     modeling/      — ResourceModel + Relation → generated OpenFGA schema
     cache/         — InMemoryCache, RedisCache (pluggable via BaseCache)
     storage/       — TenantStore, ModelRegistry (Postgres, Redis, hybrid)
     audit/         — audit events, Postgres and batching loggers
     core/          — engine, tenant manager, model sync, migrations, locks, metrics, tracing
     control_plane/ — optional management API on top of all of this
```

Key components:

| Module | Purpose |
| ------ | ------- |
| [`py_authz/api.py`](py_authz/api.py) | `Authz` (single-tenant) and `MultiTenantAuthz` public entry points. |
| [`py_authz/sync.py`](py_authz/sync.py) | `SyncAuthz` — the same methods, blocking, for synchronous code. |
| [`py_authz/core/enforcement.py`](py_authz/core/enforcement.py) | `AuthzEngine` — validate → cache → OpenFGA → audit. |
| [`py_authz/core/types.py`](py_authz/core/types.py) | Frozen `Identity`, `Resource`, `AuthzRequest` dataclasses. |
| [`py_authz/modeling/base.py`](py_authz/modeling/base.py) | `ResourceModel` metaclass + `Relation` declarative API. |
| [`py_authz/modeling/conditions.py`](py_authz/modeling/conditions.py) | `Condition` — attribute-based rules (CEL). |
| [`py_authz/modeling/generator.py`](py_authz/modeling/generator.py) | Emits OpenFGA JSON schema from registered models. |
| [`py_authz/core/model_lifecycle.py`](py_authz/core/model_lifecycle.py) | Validates, diffs and uploads a model, and records its version. |
| [`py_authz/core/tenant_manager.py`](py_authz/core/tenant_manager.py) | Atomic tenant provisioning with distributed locks. |
| [`py_authz/clients/openfga.py`](py_authz/clients/openfga.py) | `httpx`-backed OpenFGA client with retries. |
| [`py_authz/adapters/`](py_authz/adapters/) | Web framework adapters, and `OIDCJWTValidator` / `KeycloakJWTValidator`. |
| [`py_authz/testkit.py`](py_authz/testkit.py) | `make_fake_authz()` — unit-test your permissions without OpenFGA. |

[`docs/architecture.md`](docs/architecture.md) has the details.

---

## Installation

Runs on **Python 3.12 to 3.15**, all tested in CI. 3.15 is recommended for new
projects; 3.12 is the oldest version supported.

Not on PyPI yet, so `pip install py-authz` fails with "No matching
distribution found" (tracked as REL-9 in [`docs/todos/`](docs/todos/)).
Install a [release](https://github.com/saladgg/py-authz/releases) from Git:

```bash
pip install "py-authz[all] @ git+https://github.com/saladgg/py-authz.git@v2.5.0"
```

Without `[all]` you get the core only (`httpx`, `attrs`, `anyio`). Or name just
the extras you need, such as `py-authz[fastapi,redis]`:

| Extra | Adds |
| ----- | ---- |
| `fastapi` | FastAPI adapter |
| `django`, `drf`, `flask` | Django, Django REST framework and Flask adapters (not in `all`) |
| `keycloak` | JWT validation, for Keycloak and any other OIDC provider |
| `redis` | Redis cache, tenant store and locks |
| `postgres` | Postgres tenant store, model registry and audit log |
| `cli` | YAML test files for `py-authz test` (the other commands don't need it) |
| `prometheus` | Exporter for the built-in metrics (`py_authz.core.prometheus`) |
| `otel` | OpenTelemetry spans and trace propagation to OpenFGA (bring your own SDK) |
| `all` | `fastapi`, `redis`, `postgres`, `keycloak`, `prometheus`, `otel` and `cli` |
| `control-plane` | The [control-plane API](#control-plane-api) (not in `all`) |

The ASGI middleware and `SyncAuthz` need no extra.

Using [`uv`](https://github.com/astral-sh/uv) (recommended for development):

```bash
make venv          # .venv with Python 3.15
make install-dev   # dev + test dependencies
```

You will also need an OpenFGA instance. A dev compose file is bundled:

```bash
docker compose up -d openfga
curl http://localhost:8082/healthz
```

---

## Quickstart

A minimal authorization check:

```python
import asyncio
import os

from py_authz import Authz, Identity, Resource
from py_authz.clients.openfga import OpenFGAClient
from py_authz.core.enforcement import AuthzEngine


async def main() -> None:
    client = OpenFGAClient(
        api_url=os.environ["FGA_API_URL"],
        store_id=os.environ["FGA_STORE_ID"],
        model_id=os.environ["FGA_MODEL_ID"],
    )
    engine = AuthzEngine(fga_client=client)
    authz = Authz(engine)

    alice = Identity(id="user:alice")
    roadmap = Resource(type="document", id="roadmap")

    # Returns bool
    allowed = await authz.enforce("editor", alice, roadmap)

    # Raises AuthorizationDenied on failure
    await authz.require("viewer", alice, roadmap)

    await client.aclose()


asyncio.run(main())
```

See [`examples/`](examples/) for end-to-end, runnable slices covering quickstart, modeling, caching, FastAPI, Keycloak, multi-tenancy, unit testing and the control plane.

---

## Declarative Modeling

Define resources and relations as Python classes — the generator emits an OpenFGA schema and `ModelSync` uploads it only when it changed.

```python
from py_authz.modeling.base import Relation, ResourceModel
from py_authz.modeling.registry import registry


class Document(ResourceModel):
    type = "document"

    owner = Relation("owner")
    editor = Relation("editor", union=["owner"])  # owner implies editor
    viewer = Relation("viewer", union=["editor"])  # editor implies viewer


registry.register(Document)
```

Type-safe checks with `Relation` objects:

```python
allowed = await authz.can(Document.viewer, alice, Document(id="roadmap"))
```

Push the model to OpenFGA when it changes:

```python
new_model_id = await authz.sync_model()
```

### Conditions (ABAC)

`subjects=` also takes public wildcards (`"user:*"`), usersets
(`"team#member"`) and conditional subjects. A `Condition` is an OpenFGA
condition: a CEL expression with typed parameters. Values fixed at grant
time go on the tuple, and the rest come from each check's `context`:

```python
from py_authz.modeling import Condition, Relation, ResourceModel

non_expired = Condition(
    "non_expired",
    "current_time < grant_time + grant_duration",
    {"current_time": "timestamp", "grant_time": "timestamp", "grant_duration": "duration"},
)


class Document(ResourceModel):
    type = "document"
    viewer = Relation("viewer", subjects=["user", "user:*", "team#member", non_expired.on("user")])


await authz.grant(
    alice,
    "viewer",
    doc,
    condition=non_expired.ref(grant_time="2026-12-02T09:00:00Z", grant_duration="24h"),
)
await authz.can(Document.viewer, alice, doc, context={"current_time": now.isoformat()})
```

`ContextualTuple(..., condition=...)` does the same for per-request tuples.
Checks that carry `context` bypass the decision cache. The in-memory testkit
can't run CEL, so give it a Python stand-in:
`make_fake_authz(condition_evaluators={"non_expired": lambda ctx: ...})`.

---

## FastAPI Integration

Two styles — pick whichever fits your codebase.

**Decorator:**

```python
from fastapi import FastAPI, Request
from py_authz.adapters.fastapi import require_fastapi, request_context_middleware

app = FastAPI()
app.middleware("http")(request_context_middleware)


@app.patch("/documents/{doc_id}")
@require_fastapi(
    authz,
    Document.editor,
    resource_getter=lambda request, doc_id: Document(id=doc_id),
)
async def update_document(request: Request, doc_id: str):
    return {"id": doc_id, "updated": True}
```

**Depends:**

```python
from fastapi import Depends
from py_authz.adapters.fastapi import require_dependency


@app.get("/documents/{doc_id}")
async def read_document(
    doc_id: str,
    _: None = Depends(
        require_dependency(
            authz,
            Document.viewer,
            resource_getter=lambda request, doc_id: Document(id=doc_id),
        )
    ),
):
    return {"id": doc_id}
```

The bundled `request_context_middleware` attaches an `X-Request-ID` header and propagates it to authz logs via a context var.

---

## Synchronous Code (Django, Flask, scripts)

`Authz` is async. From synchronous code, wrap it in `SyncAuthz`, which runs every call on one long-lived background event loop. Don't use `asyncio.run(authz.can(...))` per call: the HTTP client's pooled connections are bound to the loop that created them, so a fresh loop per call breaks every other request.

```python
from py_authz import SyncAuthz

authz = SyncAuthz(Authz(engine))  # create once, at startup
if authz.can("viewer", user, Document(id="roadmap")):
    ...
authz.close()  # at shutdown (or use `with SyncAuthz(...)`)
```

Every `Authz` coroutine method is available as a blocking method of the same name, and the object is safe to share across threads. The `@authorize` decorator's sync path uses the same mechanism automatically.

### Framework adapters

They all respond the same way:
- **403** when the check is denied.
- **401** when there's no identity.
- **503** when OpenFGA is unreachable, or the request goes through with `fail_open=True`.
- **500** when OpenFGA rejects the check, for example because of an unknown relation. This one never fails open.

`authz` can also be a callable that returns one per request, which is how multi-tenant apps use them.

```python
# Django (`py-authz[django]`). Identity: request.identity, else user:<request.user.pk>
from py_authz.adapters.django import require_django


@require_django(authz, Document.viewer, resource_getter=lambda request, doc_id: Document(id=doc_id))
def document_detail(request, doc_id): ...


# Django REST framework (`py-authz[drf]`): checks each object DRF loads
from py_authz.adapters.drf import authz_permission


class DocumentViewSet(ModelViewSet):
    permission_classes = [
        IsAuthenticated,
        authz_permission(authz, Document.viewer, resource_getter=lambda d: Document(id=d.pk)),
    ]


# Flask (`py-authz[flask]`). Identity: flask.g.identity
from py_authz.adapters.flask import flask_check, require_flask


@app.get("/documents/<doc_id>")
@require_flask(authz, Document.viewer, resource_getter=lambda request, doc_id: Document(id=doc_id))
def document(doc_id): ...


@bp.before_request
def guard():
    flask_check(authz, "member", Workspace(id=request.view_args["workspace_id"]))


# Any ASGI app (Starlette, Litestar, Quart). Takes the *async* Authz.
# Identity: scope["state"]["identity"]
from py_authz.adapters.asgi import AuthzMiddleware


def rule(scope):  # -> (relation, resource), or None to skip the check
    if scope["path"].startswith("/documents/"):
        return Document.viewer, Document(id=scope["path"].rsplit("/", 1)[-1])
    return None


app = AuthzMiddleware(app, async_authz, rule)
```

---

## Keycloak and OIDC JWT Validation

`KeycloakJWTValidator` fetches the JWKS, fetches it again when Keycloak rotates its keys, and validates RS256 tokens into a normalized `Identity`.

```python
from py_authz.adapters.keycloak import KeycloakJWTValidator

validator = KeycloakJWTValidator(
    issuer="https://auth.example.com/realms/myrealm",
    audience="my-client-id",
)

payload = await validator.validate(token)
identity = validator.to_identity(payload)  # Identity(id="user:<sub>")
```

> Your OpenFGA tuples must use the same user string (`user:<sub>`), or override `to_identity` to normalize.

For Auth0, Okta, Cognito and other providers, use `OIDCJWTValidator` from
`py_authz.adapters.oidc`. It takes the same arguments and finds the JWKS
through OIDC discovery.

---

## Caching

Any `BaseCache` implementation plugs into the engine. A cache hit short-circuits the OpenFGA call. Decisions live for 60 seconds
unless you pass `cache_ttl=`.

```python
from py_authz.cache.memory import InMemoryCache
from py_authz.cache.redis import RedisCache

engine = AuthzEngine(fga_client=client, cache=InMemoryCache())
# or for production:
engine = AuthzEngine(fga_client=client, cache=RedisCache(url="redis://localhost:6379"))
```

Cache keys are deterministic per (user, action, resource type, resource id), so
`Authz.grant`/`revoke` can invalidate the exact entry. Pass
`invalidate_identity_on_write=True` to drop all of that user's entries instead,
which also covers relations the changed one implies. The key format itself is
opaque (each field is length-prefixed so values containing separators can't
collide; see `AuthzRequest.cache_key()`): don't parse it. To drop every entry
for one user, build the prefix with `AuthzRequest.identity_prefix(user_id)`.

Tuples written by another system bypass `grant`/`revoke`, so nothing
invalidates them. Poll OpenFGA's change log to catch up:

```python
token = None
while True:
    token = await authz.invalidate_from_changes(token)  # drops affected entries
    await asyncio.sleep(10)
```

A change to a user drops that user's entries. Any other change (a group's
members, a document's parent folder) drops all of them, since it can affect
anyone. If your principals aren't `user:` or `service_account:`, pass
`AuthzEngine(principal_types=["employee", ...])` to keep the first rule for them.

A revoke also wins over a check that was already running: the older answer
isn't cached. If the cache itself fails, checks go to OpenFGA, and after three
failures in a row the cache is skipped and retried every five seconds.

On Redis Cluster, give `RedisCache` a hash tag as its prefix, such as
`RedisCache(..., prefix="{py_authz}:")`, so that all its keys share a slot.

---

## More Queries

```python
from py_authz.core.types import Consistency

# Read-after-write: skip OpenFGA's and py-authz's caches for this check.
await authz.grant(alice, "editor", doc)
await authz.can("editor", alice, doc, consistency=Consistency.HIGHER_CONSISTENCY)

# Many checks at once: cache first, then OpenFGA's /batch-check (1.8+;
# falls back to concurrent /check on older servers). Results in input order.
results = await authz.bulk_enforce([("viewer", alice, doc1), ("viewer", bob, doc2)])

# Who can view this? Follows the model (unions, parents, usersets).
await authz.list_users(Document.viewer, doc)  # ["user:alice", "user:*"]
await authz.list_users("viewer", doc, ["group#member"])  # ["group:eng#member"]

# Debug a model: one level of the userset tree; raw change log.
await authz.expand("viewer", doc)
await authz.read_changes(type="document", page_size=100)
```

A client-wide default: `OpenFGAConnection(url, consistency=Consistency.HIGHER_CONSISTENCY)`.

---

## Tracing

With `py-authz[otel]` installed and an OpenTelemetry SDK configured in your
app, py-authz emits spans and sends W3C `traceparent` to OpenFGA, so
OpenFGA's own spans join the same trace. Without an SDK it costs nothing.

| Span | Attributes |
| ---- | ---------- |
| `py_authz.enforce` | relation, object type, tenant id, `cache_hit`, `allowed` |
| `py_authz.bulk_enforce`, `py_authz.list_objects` | batch size / result count |
| `py_authz.cache.get`, `py_authz.cache.set` | `cache_hit` |
| `OpenFGA POST /stores/{store_id}/check` (client) | method, route, server, store id, status, retries |

User and object ids are never span attributes. A denial is a normal
result, not an error status. For server spans in the control plane, set
`CONTROL_PLANE_OTEL=true` and install `opentelemetry-instrumentation-fastapi`.

---

## Multi-Tenancy

`MultiTenantAuthz` resolves a tenant to its OpenFGA store, optionally auto-provisioning missing tenants with distributed locks.

```python
from py_authz import MultiTenantAuthz
from py_authz.clients.openfga import OpenFGAConnection
from py_authz.clients.openfga_auth import OpenFGACredentials
from py_authz.core.tenant_resolver import StoreBackedResolver
from py_authz.storage.postgres import PostgresModelRegistry, PostgresTenantStore

tenant_store = PostgresTenantStore(dsn=os.environ["TENANT_STORE_CONN"])
model_registry = PostgresModelRegistry(dsn=os.environ["TENANT_STORE_CONN"])
await tenant_store.connect()
await model_registry.connect()

# One HTTP pool and one set of credentials for every tenant's store.
connection = OpenFGAConnection(
    os.environ["FGA_API_URL"],
    auth=OpenFGACredentials.from_env("FGA_").build_auth(),  # None if unauthenticated
)

mt = MultiTenantAuthz(
    connection=connection,
    # Resolvers expose `.resolve()`; stores expose `.get()`. Wrap the store.
    tenant_resolver=StoreBackedResolver(tenant_store),
    # Optional: pin each tenant to the model id its last sync recorded,
    # instead of "latest in the store" (refreshed every 60 s).
    model_registry=model_registry,
    tenant_manager=my_manager,  # optional auto-provisioning
)

authz = await mt.for_tenant("acme-corp")
await authz.enforce("editor", alice, roadmap)
```

`api_url=` still works in place of `connection=` (the instance then owns
its connection). `model_id=` is deprecated: model ids are per store, so
one id can't fit every tenant; use `model_registry=` instead.

Apply model migrations across every tenant:

```python
from py_authz.core.migrations_manager import MigrationManager

manager = MigrationManager(
    connection=connection,  # or api_url=...
    tenant_store=my_tenant_store,  # e.g. PostgresTenantStore
    model_registry=my_model_registry,  # e.g. PostgresModelRegistry
)
result = await manager.migrate_all(tenant_ids)  # or list_tenant_ids() for "all tenants"
# result.succeeded: dict[tenant_id, model_id]; result.failed: dict[tenant_id, Exception]
```

Or, more commonly, via the CLI's `migrate` command (below) instead of calling
`MigrationManager` directly.

---

## Control-Plane API

`py_authz.control_plane` is an optional FastAPI service for operating a
py-authz deployment over HTTP — everything `MultiTenantAuthz`/
`TenantManager`/`ModelSync`/`MigrationManager` already do, exposed as
routes, plus the pieces the library never had on its own: service
accounts (machine identities, argon2-hashed secrets), tenant onboarding
from a YAML or JSON template (including Keycloak users, groups and roles),
operator authentication/RBAC (dogfooded on py-authz itself — a `system`/`tenant`
`owner → admin → operator → auditor → viewer` role chain), model version
history/rollback, audit-log querying, and request limits.

To try it with demo data: `make setup`, then `make dev`, and open
`http://localhost:3001`. Sign in as `alice`/`alice`; `make otp` prints the
two-factor code.

It needs the `control-plane` [extra](#installation).

```python
from py_authz.control_plane.app import create_app

app = create_app()  # reads ControlPlaneSettings.from_env()
```

A [`control-panel/`](control-panel/) Next.js frontend sits on top of it —
a BFF (Backend-for-Frontend) session (the browser holds one httpOnly
cookie, never a raw token) covering every screen: tenants, onboarding, authorization
models, migrations, service accounts, operators & roles, audit log,
relationship explorer, and cache.

See [`docs/control_plane.md`](docs/control_plane.md) for a full
walkthrough (dev stack, RBAC store, break-glass bootstrap, curl examples
for every route, then running the frontend on top),
[`examples/14_control_plane_api.py`](examples/14_control_plane_api.py)
for the runnable half of the backend, and
[`control-panel/README.md`](control-panel/README.md) for the frontend's
own architecture.

---

## CLI

Installed as the `py-authz` script. `test` needs the `cli` extra for YAML
files, and commands that use Postgres or Redis need that extra. Run `py-authz
--help` or `py-authz <command> --help` for the full flag list, or
`py-authz --version` to check the installed version.

```bash
# Generate the OpenFGA schema from your registered models
py-authz generate-model --module myapp.authz.models --output model.json
# ...or as OpenFGA DSL, for review
py-authz generate-model --module myapp.authz.models --format dsl

# Preview what a sync would change (--exit-code: exit 1 if it would)
py-authz diff --module myapp.authz.models --store-id $STORE_ID --exit-code

# Assert the model in CI with `fga model test` YAML files. Without
# --api-url/FGA_API_URL the in-memory testkit runs them (no conditions);
# with it, each test gets an ephemeral store on that OpenFGA.
py-authz test --module myapp.authz.models tests/authz/*.fga.yaml

# One-off check against the live store
py-authz check user:anne viewer document:roadmap --context '{"now": "2026-12-02T00:00:00Z"}'

# Diff + sync to a running OpenFGA instance
py-authz sync --module myapp.authz.models --api-url http://localhost:8082 --store-id $STORE_ID

# Roll the current model out across every known tenant (preview first, then confirm)
py-authz migrate --backend postgres --module myapp.authz.models --all-tenants --dry-run
py-authz migrate --backend postgres --module myapp.authz.models --all-tenants --yes

# Or just one tenant, with a machine-readable JSON summary for CI
py-authz migrate --backend postgres --tenant acme-corp --api-url http://localhost:8082 --json

# Apply py-authz's own Postgres schema migrations (needs the postgres extra too);
# `db status --check` exits 1 while any are pending
py-authz db migrate --dsn $POSTGRES_DSN
py-authz db status --dsn $POSTGRES_DSN --check

# Audit retention: delete rows older than 90 days in short batches
# (count first; a real purge asks to confirm, or needs --yes in CI/cron)
py-authz audit purge --older-than 90d --dry-run
py-authz audit purge --older-than 90d --yes
```

Every command accepts its config either as a CLI flag or via an environment
variable (a flag always wins) — `--store-id`/`FGA_STORE_ID`,
`--api-url`/`FGA_API_URL`, `--model-id`/`FGA_MODEL_ID`, `migrate
--conn`/`TENANT_STORE_CONN`, and `db`/`audit --dsn`/`POSTGRES_DSN`.
See `py-authz <command> --help` for the exact list per command.

---

## Project Layout

```
py-authz/
├── py_authz/
│   ├── api.py                # Authz, MultiTenantAuthz (public entry points)
│   ├── sync.py               # SyncAuthz, for synchronous code
│   ├── testkit.py            # In-memory OpenFGA stand-in for unit tests
│   ├── core/                 # Engine, types, exceptions, tenants, model sync, metrics, tracing
│   ├── clients/              # OpenFGA client and credentials, Keycloak admin client
│   ├── modeling/             # ResourceModel, Relation, Condition, generator, DSL, registry
│   ├── cache/                # BaseCache, InMemoryCache, RedisCache
│   ├── storage/              # TenantStore / ModelRegistry (Postgres, Redis, hybrid)
│   ├── audit/                # Audit events, Postgres and batching loggers
│   ├── adapters/             # FastAPI, Django, DRF, Flask, ASGI, OIDC/Keycloak
│   ├── validation/           # Authorization model validation
│   ├── cli/                  # py-authz CLI (env-var config via cli/config.py)
│   ├── control_plane/        # Optional FastAPI management API (tenants, onboarding, models, service accounts, RBAC)
│   └── utils/                # Optional-dependency loader, retry, circuit breaker
├── tests/                    # Mirrors source layout; pytest-asyncio auto mode
├── examples/                 # Runnable end-to-end examples
├── control-panel/            # Next.js frontend for py_authz.control_plane (separate deployable)
├── docs/                     # Guides, upgrade notes, design notes, past audits
├── docker/                   # API image, Keycloak realm and theme, Postgres init
├── scripts/                  # Demo stack, 2FA codes, release checks
├── .github/workflows/        # CI + semantic-release
├── docker-compose.yml        # Dev OpenFGA/Keycloak/Redis/Postgres stack
├── Makefile                  # Every task; `make help` lists them
└── pyproject.toml
```

---

## Development

```bash
make venv            # .venv with Python 3.15 (via uv)
make install-dev     # install all dependencies including dev tools
make help            # everything else
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full development setup,
conventions, testing, and PR workflow. Found a security issue? See
[`SECURITY.md`](SECURITY.md) instead of opening a public issue.

---

## Testing

```bash
# Full suite + coverage
make test

# Single file
uv run pytest tests/core/test_enforcement.py

# Single test
uv run pytest tests/core/test_enforcement.py -k "test_name"
```

`tests/conftest.py` provides a `MockOpenFGAClient`, pre-built `Identity`/`Resource` fixtures, and an `AuthzEngine` wired to an in-memory cache for fast unit tests. `make test-integration` runs `tests/live/` against real services; see [`CONTRIBUTING.md`](CONTRIBUTING.md#testing).

---

## Release Process

Releases are fully automated via [`python-semantic-release`](https://python-semantic-release.readthedocs.io). Merges to `main` with [Conventional Commits](https://www.conventionalcommits.org) trigger:

1. Version bump in `pyproject.toml` and this README.
2. `CHANGELOG.md` generation.
3. Git tag + GitHub release.
4. `python -m build` sdist/wheel attached to the release.

Commit tags: `feat` (minor), `fix` / `perf` / `refactor` (patch), plus `docs`, `chore`, `build`, `ci`, `test`, `style` (no release).

Before upgrading, read [`docs/upgrading.md`](docs/upgrading.md).

---

## License

[MIT](LICENSE) © Salad Guyo
