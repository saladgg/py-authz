"""
Plain ASGI middleware (DX3-18) — Starlette, Litestar, Quart, or any ASGI
app. Uses the async `Authz` directly (ASGI already has an event loop).

    def rule(scope):
        if scope["path"].startswith("/documents/"):
            return Document.viewer, Document(id=scope["path"].rsplit("/", 1)[-1])
        return None  # not guarded

    app = AuthzMiddleware(app, authz, rule)

The default identity is `scope["state"]["identity"]`, set by an earlier
authentication middleware. HTTP requests get a JSON `{"detail": ...}` with
the shared decision table's status (403 denied, 401 no identity, 503
outage or allowed with `fail_open=True`, 500 when OpenFGA rejects the
check); a websocket is closed with code 1008 before it is accepted.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from py_authz.adapters._decision import NO_IDENTITY, decide_async, resolve_async
from py_authz.core.types import Identity

Scope = MutableMapping[str, Any]
Rule = Callable[[Scope], "tuple[Any, Any] | None | Awaitable[tuple[Any, Any] | None]"]

_POLICY_VIOLATION = 1008


def default_user_getter(scope: Scope) -> Identity | None:
    return (scope.get("state") or {}).get("identity")


class AuthzMiddleware:
    def __init__(
        self,
        app,
        authz,
        rule: Rule,
        *,
        user_getter: Callable[[Scope], Identity | None] = default_user_getter,
        fail_open: bool = False,
    ):
        """
        Args:
            app: the wrapped ASGI app.
            authz: an `Authz`, or a sync/async callable taking the scope
                and returning one (multi-tenant).
            rule: `scope -> (relation, resource) | None` (may be async);
                `None` lets the request through unchecked.
        """
        self.app = app
        self.authz = authz
        self.rule = rule
        self.user_getter = user_getter
        self.fail_open = fail_open

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        target = self.rule(scope)
        if hasattr(target, "__await__"):
            target = await target  # type: ignore[misc]
        if target is None:
            await self.app(scope, receive, send)
            return
        relation, resource = target  # type: ignore[misc]

        user = self.user_getter(scope)
        if user is None:
            decision = NO_IDENTITY
        else:

            async def check() -> bool:
                authz = await resolve_async(self.authz, scope)
                return await authz.can(relation, user, resource)

            decision = await decide_async(check, relation, fail_open=self.fail_open)

        if decision.allowed:
            await self.app(scope, receive, send)
        elif scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": _POLICY_VIOLATION})
        else:
            body = json.dumps({"detail": decision.detail}).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": decision.status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
