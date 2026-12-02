"""
Django adapter (DX3-18): a function-view decorator on top of `SyncAuthz`.

    authz = SyncAuthz(Authz(engine))  # once, at startup

    @require_django(
        authz, Document.viewer, resource_getter=lambda request, doc_id: Document(id=doc_id)
    )
    def document_detail(request, doc_id): ...

Responses follow the shared decision table (`adapters/_decision.py`):
403 denied, 401 no identity, 503 outage (or allowed with `fail_open=True`),
500 when OpenFGA rejects the check. Class-based views:
`method_decorator(require_django(...), name="dispatch")`.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import TYPE_CHECKING, Any

from py_authz.adapters._decision import NO_IDENTITY, decide, resolve_sync
from py_authz.core.types import Identity
from py_authz.modeling.base import Relation
from py_authz.utils.deps import require_django as _require_django_dep

if TYPE_CHECKING:
    from django.http import HttpRequest, JsonResponse
else:
    HttpRequest, JsonResponse = _require_django_dep()


def default_user_getter(request: HttpRequest) -> Identity | None:
    """`request.identity` if middleware set one, else `user:<pk>` for an
    authenticated Django user, else `None` (401)."""
    identity = getattr(request, "identity", None)
    if identity is not None:
        return identity
    user = getattr(request, "user", None)
    if user is not None and user.is_authenticated:
        return Identity(id=f"user:{user.pk}")
    return None


def require_django(
    authz,
    relation: Relation | str,
    *,
    resource_getter: Callable[..., Any],
    user_getter: Callable[[HttpRequest], Identity | None] = default_user_getter,
    fail_open: bool = False,
):
    """Decorate a function view. `resource_getter(request, *args,
    **kwargs)` gets the view's own arguments; `authz` is a `SyncAuthz` or a
    callable taking the request and returning one (multi-tenant)."""

    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            user = user_getter(request)
            if user is None:
                return _response(NO_IDENTITY)
            resource = resource_getter(request, *args, **kwargs)
            decision = decide(
                lambda: resolve_sync(authz, request).can(relation, user, resource),
                relation,
                fail_open=fail_open,
            )
            if not decision.allowed:
                return _response(decision)
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def _response(decision):
    return JsonResponse({"detail": decision.detail}, status=decision.status)
