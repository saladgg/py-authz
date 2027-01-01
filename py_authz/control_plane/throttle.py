"""
Request limits for the control-plane API.

- Failed sign-ins, per client network. Over the limit, an unknown
  service-account secret is refused before the database is asked about
  it. Credentials that work keep working: operators' signed tokens are
  always checked (cheap, no database), and so is a secret accepted
  recently. Everyone using the panel shares its address, as does everyone
  behind a proxy whose headers aren't trusted, so blocking the whole
  network would let one attacker sign everybody out.
- Requests, per operator or service account, with a lower limit for the
  routes marked `@expensive`.

Each limit is a count per fixed 60-second window; 0 turns it off.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from fastapi import HTTPException

from py_authz.control_plane.rate_limit import COUNT_IN_WINDOW, WithFallback

WINDOW_SECONDS = 60


def expensive[F: Callable[..., Any]](endpoint: F) -> F:
    """Mark a route (below its `@router` line) as starting heavy work."""
    endpoint._authz_expensive = True  # type: ignore[attr-defined]
    return endpoint


def is_expensive(endpoint: Any) -> bool:
    return getattr(endpoint, "_authz_expensive", False)


@dataclass(frozen=True)
class RequestLimits:
    failed_sign_ins: int = 60
    requests: int = 1200
    expensive: int = 60


class Counter(Protocol):
    """Both methods return the count and the seconds left in the window."""

    async def hit(self, key: str) -> tuple[int, int]: ...

    async def peek(self, key: str) -> tuple[int, int]: ...


class InMemoryCounter:
    """One process's own counts: with several replicas, each allows the
    full limit."""

    MAX_KEYS = 10_000

    def __init__(self, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        #: key -> (window end, count), oldest window first.
        self._windows: dict[str, tuple[float, int]] = {}

    def _current(self, key: str) -> tuple[float, int]:
        now = self._clock()
        end, count = self._windows.get(key, (0.0, 0))
        return (end, count) if end > now else (now + WINDOW_SECONDS, 0)

    def _left(self, end: float) -> int:
        return max(1, round(end - self._clock()))

    async def hit(self, key: str) -> tuple[int, int]:
        end, count = self._current(key)
        if count == 0:
            self._windows.pop(key, None)  # re-inserted last, to stay in order
            while len(self._windows) >= self.MAX_KEYS:
                del self._windows[next(iter(self._windows))]
        self._windows[key] = (end, count + 1)
        return count + 1, self._left(end)

    async def peek(self, key: str) -> tuple[int, int]:
        end, count = self._current(key)
        return count, self._left(end)


class RedisCounter:
    """Counts shared by every replica."""

    def __init__(self, client, *, prefix: str = "py_authz:control_plane:throttle:"):
        self._client = client
        self._prefix = prefix

    async def hit(self, key: str) -> tuple[int, int]:
        count, left = await self._client.eval(
            COUNT_IN_WINDOW, 1, self._prefix + key, WINDOW_SECONDS
        )
        return int(count), int(left)

    async def peek(self, key: str) -> tuple[int, int]:
        count = await self._client.get(self._prefix + key)
        return int(count or 0), WINDOW_SECONDS


class FallbackCounter(WithFallback):
    """`RedisCounter`, or this process's own counts while Redis is down."""

    async def hit(self, key: str) -> tuple[int, int]:
        return await self._call("hit", key)

    async def peek(self, key: str) -> tuple[int, int]:
        return await self._call("peek", key)


class RequestThrottle:
    def __init__(self, counter: Counter, limits: RequestLimits | None = None):
        self._counter = counter
        self.limits = limits or RequestLimits()

    async def check_network(self, network: str) -> None:
        """Before looking up a secret: refuse if this network's sign-ins
        have been failing."""
        if self.limits.failed_sign_ins:
            count, left = await self._counter.peek(f"failed:{network}")
            if count >= self.limits.failed_sign_ins:
                raise _too_many("Too many failed sign-ins from this network.", left)

    async def sign_in_failed(self, network: str) -> None:
        """Only counts: the caller still gets its 401, which is what sends
        a panel user with an expired token back to sign-in."""
        if self.limits.failed_sign_ins:
            await self._counter.hit(f"failed:{network}")

    async def spend(self, principal_id: str, *, expensive: bool) -> None:
        """Count one request by a signed-in caller."""
        if self.limits.requests:
            await self._spend(f"requests:{principal_id}", self.limits.requests)
        if expensive and self.limits.expensive:
            await self._spend(f"expensive:{principal_id}", self.limits.expensive)

    async def _spend(self, key: str, limit: int) -> None:
        count, left = await self._counter.hit(key)
        if count > limit:
            raise _too_many("Too many requests.", left)


def _too_many(what: str, seconds: int) -> HTTPException:
    return HTTPException(
        429, f"{what} Try again in {seconds} seconds.", headers={"Retry-After": str(seconds)}
    )
