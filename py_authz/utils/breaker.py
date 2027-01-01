"""
Stop waiting on a dependency that keeps failing.

An optional dependency such as the decision cache has a fallback, but
finding out that it's down costs a timeout. Without this, every request
pays that timeout for as long as the outage lasts.
"""

import time
from collections.abc import Callable


class CircuitBreaker:
    """
    Skips calls after `threshold` failures in a row. Every `cooldown`
    seconds after that, one caller is let through to see whether the
    dependency is back; its success resumes normal use.

        if breaker.allow():
            try:
                value = await cache.get(key)
            except Exception:
                breaker.failure()
            else:
                breaker.success()
    """

    def __init__(
        self,
        *,
        threshold: int = 3,
        cooldown: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        if threshold < 1 or cooldown <= 0:
            raise ValueError("threshold and cooldown must be positive")
        self.threshold = threshold
        self.cooldown = cooldown
        self._clock = clock
        self._failures = 0
        self._retry_at: float | None = None

    def allow(self) -> bool:
        if self._retry_at is None:
            return True
        now = self._clock()
        if now < self._retry_at:
            return False
        self._retry_at = now + self.cooldown  # the others keep skipping
        return True

    def success(self) -> None:
        self._failures = 0
        self._retry_at = None

    def failure(self) -> bool:
        """Returns True if this failure is the one that opened the breaker."""
        self._failures += 1
        if self._failures < self.threshold:
            return False
        opened = self._retry_at is None
        self._retry_at = self._clock() + self.cooldown
        return opened
