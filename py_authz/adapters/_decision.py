"""
The one authorization decision table shared by the Django, DRF, Flask and
ASGI adapters (DX3-18). It is the FastAPI adapter's (ARCH3-7):

    allowed                          -> 200 (proceed)
    denied                           -> 403
    no identity                      -> 401
    ExternalServiceError / timeout   -> 503, or proceed when fail_open
    UpstreamRequestRejected          -> 500, never fails open
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from py_authz.core.exceptions import ExternalServiceError, UpstreamRequestRejected
from py_authz.modeling.base import Relation

OK = 200
UNAUTHORIZED = 401
FORBIDDEN = 403
MISCONFIGURED = 500
UNAVAILABLE = 503


@dataclass(frozen=True)
class Decision:
    status: int
    detail: str = ""

    @property
    def allowed(self) -> bool:
        return self.status == OK


ALLOW = Decision(OK)
NO_IDENTITY = Decision(UNAUTHORIZED, "Unauthorized")
_REJECTED = Decision(MISCONFIGURED, "Authorization check rejected — server misconfiguration")
_DOWN = Decision(UNAVAILABLE, "Authorization service unavailable")


def relation_name(relation: Relation | str) -> str:
    return relation.name if isinstance(relation, Relation) else relation


def _denied(relation: Relation | str) -> Decision:
    return Decision(FORBIDDEN, f"Forbidden: cannot {relation_name(relation)}")


def decide(check: Callable[[], bool], relation: Relation | str, *, fail_open: bool) -> Decision:
    """Run a blocking `check()` and map its outcome to a `Decision`."""
    try:
        allowed = check()
    except UpstreamRequestRejected:
        return _REJECTED
    except (ExternalServiceError, TimeoutError):
        return ALLOW if fail_open else _DOWN
    return ALLOW if allowed else _denied(relation)


async def decide_async(
    check: Callable[[], Awaitable[bool]], relation: Relation | str, *, fail_open: bool
) -> Decision:
    """`decide()` for an async check (the ASGI middleware)."""
    try:
        allowed = await check()
    except UpstreamRequestRejected:
        return _REJECTED
    except (ExternalServiceError, TimeoutError):
        return ALLOW if fail_open else _DOWN
    return ALLOW if allowed else _denied(relation)


def resolve_sync(authz, request):
    """`authz` may be a `SyncAuthz` or a callable returning one per request."""
    return authz(request) if callable(authz) else authz


async def resolve_async(authz, scope):
    """`authz` may be an `Authz` or a sync/async callable returning one."""
    if not callable(authz):
        return authz
    value = authz(scope)
    return await value if inspect.isawaitable(value) else value
