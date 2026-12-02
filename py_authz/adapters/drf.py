"""
Django REST framework adapter (DX3-18): a `BasePermission` factory on top
of `SyncAuthz`.

    class DocumentViewSet(ModelViewSet):
        permission_classes = [
            IsAuthenticated,
            authz_permission(authz, Document.viewer, resource_getter=lambda d: Document(id=d.pk)),
        ]

Denied -> `False` (DRF answers 403, or 401 for an unauthenticated
request). An outage raises a 503 (or allows with `fail_open=True`); a
check OpenFGA rejects raises a 500.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from py_authz.adapters._decision import MISCONFIGURED, UNAVAILABLE, decide, resolve_sync
from py_authz.adapters.django import default_user_getter
from py_authz.core.types import Identity, Resource
from py_authz.modeling.base import Relation, ResourceModel
from py_authz.utils.deps import require_drf

if TYPE_CHECKING:
    from rest_framework.exceptions import APIException
    from rest_framework.permissions import BasePermission
else:
    APIException, BasePermission = require_drf()


class AuthzUnavailable(APIException):
    status_code = UNAVAILABLE
    default_detail = "Authorization service unavailable"
    default_code = "authz_unavailable"


class AuthzMisconfigured(APIException):
    status_code = MISCONFIGURED
    default_detail = "Authorization check rejected — server misconfiguration"
    default_code = "authz_misconfigured"


def _as_resource(obj: Any) -> Resource | ResourceModel:
    if isinstance(obj, Resource | ResourceModel):
        return obj
    raise TypeError(
        f"authz_permission got a {type(obj).__name__}; pass resource_getter= to map it "
        "to a ResourceModel or Resource"
    )


def authz_permission(
    authz,
    relation: Relation | str,
    *,
    resource_getter: Callable[[Any], Resource | ResourceModel] | None = None,
    view_resource_getter: Callable[[Any, Any], Resource | ResourceModel] | None = None,
    user_getter: Callable[[Any], Identity | None] = default_user_getter,
    fail_open: bool = False,
) -> type:
    """
    Build a DRF permission class.

    - `has_object_permission` checks `relation` on `resource_getter(obj)`
      (or `obj` itself when it already is a `ResourceModel`/`Resource`).
    - `has_permission` checks `relation` on `view_resource_getter(request,
      view)` when given (e.g. a parent resource on a list endpoint), and
      otherwise allows, leaving the decision to the object check.
    """
    to_resource = resource_getter or _as_resource

    def check(request, resource) -> bool:
        user = user_getter(request)
        if user is None:
            return False
        decision = decide(
            lambda: resolve_sync(authz, request).can(relation, user, resource),
            relation,
            fail_open=fail_open,
        )
        if decision.status == UNAVAILABLE:
            raise AuthzUnavailable()
        if decision.status == MISCONFIGURED:
            raise AuthzMisconfigured()
        return decision.allowed

    class AuthzPermission(BasePermission):
        message = "Forbidden"

        def has_permission(self, request, view) -> bool:
            if view_resource_getter is None:
                return True
            return check(request, view_resource_getter(request, view))

        def has_object_permission(self, request, view, obj) -> bool:
            return check(request, to_resource(obj))

    AuthzPermission.__name__ = f"AuthzPermission_{_name(relation)}"
    return AuthzPermission


def _name(relation: Relation | str) -> str:
    return relation.name if isinstance(relation, Relation) else relation
