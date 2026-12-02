# DX3-18: Django/DRF, Flask and ASGI adapters

**Status:** shipped (batch 5, 2026-12-02).

## Problem

`adapters/` covered only FastAPI, Keycloak and OIDC. Django and Flask users
had to hand-write the check, the identity lookup and the error mapping.
Each hand-written version is a chance to get fail-open behaviour wrong,
for example by treating an OpenFGA outage as "allowed" or a model error
as an outage. ARCH3-2's `SyncAuthz` made blocking checks safe, but
nothing used it.

## Design

One shared decision function, `adapters/_decision.py`:

    decide(check: () -> bool, *, fail_open) -> Decision(status, detail)

The decision table is the FastAPI adapter's (ARCH3-7), so every framework
behaves the same:

| outcome                                                | status |
| ------------------------------------------------------ | ------ |
| allowed                                                | 200    |
| denied                                                 | 403    |
| no identity                                            | 401    |
| `ExternalServiceError` / `TimeoutError` (outage)       | 503, or allowed with `fail_open=True` |
| `UpstreamRequestRejected` (OpenFGA rejected the check) | 500, never fails open |

Each adapter has the same arguments: `authz`, `relation` (a `Relation` or
its name), `resource_getter`, `user_getter` and `fail_open`. As in the
FastAPI adapter, `authz` may also be a callable that resolves one per
request (multi-tenant).

- **Django** (`adapters/django.py`, the `django` extra).
  `@require_django(authz, Document.viewer, resource_getter=lambda
  request, doc_id: Document(id=doc_id))` wraps a function view. `authz` is
  a `SyncAuthz`. The default user getter reads `request.identity`, then
  falls back to `Identity(f"user:{request.user.pk}")` for an
  authenticated Django user.
- **DRF** (`adapters/drf.py`, the `drf` extra).
  `authz_permission(authz, relation, resource_getter=None)` returns a
  `BasePermission` subclass.
  - `has_object_permission` checks the object, mapped through
    `resource_getter(obj)`, or used as-is when it's a `ResourceModel` or
    `Resource`.
  - `has_permission` checks only when `view_resource_getter(request, view)`
    is given.
  - A denial returns `False`, so DRF answers 403, or 401 when the request
    is unauthenticated.
  - An outage raises a 503 `APIException`, and a misconfiguration a 500.
- **Flask** (`adapters/flask.py`, the `flask` extra).
  - `@require_flask(...)` decorates a view. `resource_getter(request,
    **view_args)`, and the default user is `flask.g.identity`.
  - `flask_check(authz, relation, resource)` aborts with the same codes,
    for use inside `before_request` hooks.
- **ASGI** (`adapters/asgi.py`, no extra). `AuthzMiddleware(app, authz,
  rule)` works on Starlette, Litestar, Quart and anything else that
  speaks ASGI.
  - It uses the *async* `Authz`, since ASGI already has a loop.
  - `rule(scope)` returns `(relation, resource)`, or `None` to skip the
    request.
  - The default user is `scope["state"]["identity"]`.
  - HTTP requests are answered with a JSON `{"detail": ...}` and the
    status above. A denied websocket is closed with code 1008 before it
    is accepted.

Every framework import happens inside its adapter module, and a missing
framework raises the usual `pip install py-authz[...]` error.

## Not done

- Django class-based views: use `method_decorator(require_django(...))`.
- Async Django views: use the async `Authz` directly.
