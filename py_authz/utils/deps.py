def require_redis():
    """
    Ensure Redis dependency is available.

    Returns:
        redis.asyncio module

    Raises:
        RuntimeError: if redis is not installed
    """
    try:
        import redis.asyncio as redis

        return redis
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("Redis support requires `pip install py-authz[redis]`") from e


def require_postgres():
    """
    Ensure asyncpg dependency is available.
    """
    try:
        import asyncpg

        return asyncpg
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("PostgreSQL support requires `pip install py-authz[postgres]`") from e


def require_fast_api():
    """
    Ensure FastAPI dependency is available.
    """
    try:
        from fastapi import HTTPException, Request, status

        return Request, HTTPException, status
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("FastAPI support requires `pip install py-authz[fastapi]`") from e


def require_argon2():
    """
    Ensure `argon2-cffi` is available.

    Used by the control-plane API's service-account credential hashing
    (`py_authz/control_plane/security.py`) — argon2, never a reversible
    encoding or a weaker hash, for the one endpoint in this library that
    authenticates a bearer secret directly rather than delegating to an
    IdP (see the control-panel architecture doc, §2.6).
    """
    try:
        from argon2 import PasswordHasher
        from argon2.exceptions import VerifyMismatchError

        return PasswordHasher, VerifyMismatchError
    except ImportError as e:  # pragma: no cover
        raise RuntimeError(
            "Service-account credentials require `pip install py-authz[control-plane]`"
        ) from e


#: Defaults applied by `redis_from_url()` (REL3-5). redis-py's own default
#: for both is `None` — block forever — so a black-holed Redis (SYNs
#: dropped rather than refused, e.g. during a network partition) used to
#: hang every `enforce()` on its inline `cache.get()`: the graceful
#: cache-failure degradation only handles *raised* errors, not hangs.
REDIS_SOCKET_TIMEOUT = 0.5
REDIS_CONNECT_TIMEOUT = 0.5
REDIS_HEALTH_CHECK_INTERVAL = 30


#: Keyword arguments every Redis client this library builds from a URL is
#: given (`redis.from_url(url, **REDIS_CLIENT_DEFAULTS)`).
REDIS_CLIENT_DEFAULTS = {
    "socket_timeout": REDIS_SOCKET_TIMEOUT,
    "socket_connect_timeout": REDIS_CONNECT_TIMEOUT,
    "health_check_interval": REDIS_HEALTH_CHECK_INTERVAL,
}


def redis_from_url(url: str, **overrides):
    """`redis.asyncio.from_url()` with `REDIS_CLIENT_DEFAULTS` applied.
    Pass keyword overrides to change any of them (or any other `from_url`
    option)."""
    redis = require_redis()
    return redis.from_url(url, **{**REDIS_CLIENT_DEFAULTS, **overrides})


def require_django():
    """Ensure Django is available (DX3-18)."""
    try:
        from django.http import HttpRequest, JsonResponse

        return HttpRequest, JsonResponse
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("Django support requires `pip install py-authz[django]`") from e


def require_drf():
    """Ensure Django REST framework is available (DX3-18)."""
    try:
        from rest_framework.exceptions import APIException
        from rest_framework.permissions import BasePermission

        return APIException, BasePermission
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("DRF support requires `pip install py-authz[drf]`") from e


def require_flask():
    """Ensure Flask is available (DX3-18)."""
    try:
        from flask import abort, g, jsonify, request

        return abort, g, jsonify, request
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("Flask support requires `pip install py-authz[flask]`") from e
