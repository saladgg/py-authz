"""
Refuse oversized request bodies before they are read into memory.

FastAPI reads and parses a route's JSON body *before* it runs the
authentication dependency, so without a limit anyone who can reach the
API could make it buffer and parse a body of any size.
"""

from fastapi import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class BodyLimitMiddleware:
    """Answer 413 to a body over `max_bytes`: from `Content-Length` when
    it's sent, otherwise as soon as the received chunks exceed the limit."""

    def __init__(self, app: ASGIApp, *, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        detail = f"Request body is larger than {self.max_bytes} bytes"
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > self.max_bytes:
            response = JSONResponse({"detail": detail}, status_code=413)
            await response(scope, receive, send)
            return

        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > self.max_bytes:
                # Raised where the route reads its body; FastAPI passes an
                # HTTPException through as the response.
                raise HTTPException(413, detail)
            return message

        await self.app(scope, limited_receive, send)
