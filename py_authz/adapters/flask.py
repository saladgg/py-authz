"""
Flask adapter (DX3-18), on top of `SyncAuthz`.

    authz = SyncAuthz(Authz(engine))  # once, at startup

    @app.get("/documents/<doc_id>")
    @require_flask(
        authz, Document.viewer, resource_getter=lambda request, doc_id: Document(id=doc_id)
    )
    def document(doc_id): ...

    @bp.before_request
    def guard():
        flask_check(authz, "member", Workspace(id=request.view_args["ws"]))

Responses follow the shared decision table (`adapters/_decision.py`):
403 denied, 401 no identity, 503 outage (or allowed with `fail_open=True`),
500 when OpenFGA rejects the check. The default identity is `g.identity`.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import TYPE_CHECKING, Any

from py_authz.adapters._decision import NO_IDENTITY, decide, resolve_sync
from py_authz.core.types import Identity
from py_authz.modeling.base import Relation
from py_authz.utils.deps import require_flask as _require_flask_dep

if TYPE_CHECKING:
    from flask import abort, g, jsonify, request
else:
    abort, g, jsonify, request = _require_flask_dep()


def default_user_getter(req) -> Identity | None:
    """`flask.g.identity`, set by your authentication code."""
    return g.get("identity")


def flask_check(
    authz,
    relation: Relation | str,
    resource: Any,
    *,
    user: Identity | None = None,
    user_getter: Callable[[Any], Identity | None] = default_user_getter,
    fail_open: bool = False,
) -> None:
    """Check `relation` on `resource` for the current request and abort
    with 401/403/500/503 unless allowed. For `before_request` hooks."""
    user = user if user is not None else user_getter(request)
    decision = (
        NO_IDENTITY
        if user is None
        else decide(
            lambda: resolve_sync(authz, request).can(relation, user, resource),
            relation,
            fail_open=fail_open,
        )
    )
    if not decision.allowed:
        response = jsonify(detail=decision.detail)
        response.status_code = decision.status
        abort(response)


def require_flask(
    authz,
    relation: Relation | str,
    *,
    resource_getter: Callable[..., Any],
    user_getter: Callable[[Any], Identity | None] = default_user_getter,
    fail_open: bool = False,
):
    """Decorate a view. `resource_getter(request, **view_args)`; `authz`
    is a `SyncAuthz` or a callable taking the request and returning one."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            flask_check(
                authz,
                relation,
                resource_getter(request, **kwargs),
                user_getter=user_getter,
                fail_open=fail_open,
            )
            return view(*args, **kwargs)

        return wrapper

    return decorator
