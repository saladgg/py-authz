"""Cache invalidation that must not fail the change it follows."""

import asyncio
import json
from collections.abc import Awaitable, Callable

from py_authz.core.context import get_request_id
from py_authz.core.logging import logger
from py_authz.utils.retry import retry_async

#: Invalidations being retried at once, at most.
MAX_RETRIES_IN_FLIGHT = 100

_retries: set[asyncio.Task] = set()


async def invalidate_or_retry(invalidate: Callable[[], Awaitable[object]], *, metrics=None) -> bool:
    """
    Run `invalidate` after a change (a tuple write, a model upload) that
    already succeeded. A failing cache must not make that change look
    failed, so the error is logged and the invalidation retried in the
    background for about 30 seconds. Until it succeeds, an old decision
    may still be served, at worst until its TTL.

    Returns whether it succeeded right away.
    """
    try:
        await invalidate()
        return True
    except Exception:
        if metrics:
            metrics.incr("authz_cache_invalidation_failed_total")
        retrying = len(_retries) < MAX_RETRIES_IN_FLIGHT
        logger.exception(
            json.dumps(
                {
                    "event": "cache_invalidation_failed",
                    "request_id": get_request_id(),
                    "retrying": retrying,
                }
            )
        )
    if retrying:
        task = asyncio.ensure_future(_retry(invalidate))
        _retries.add(task)
        task.add_done_callback(_retries.discard)
    return False


async def _retry(invalidate: Callable[[], Awaitable[object]]) -> None:
    try:
        await retry_async(invalidate, retryable=(Exception,), max_retries=5, base_delay=0.5)
    except Exception:
        logger.exception(json.dumps({"event": "cache_invalidation_gave_up"}))
