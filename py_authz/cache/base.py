from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence


class BaseCache(ABC):
    """
    Abstract base class for cache backends.

    This defines the contract that all cache implementations must follow.
    It enables pluggable caching strategies (e.g., in-memory, Redis).

    Design Principles:
        - Async-first (to support modern Python frameworks)
        - Minimal interface (get/set/delete)
        - TTL support for cache invalidation
    """

    @abstractmethod
    async def get(self, key: str) -> bool | None:
        """
        Retrieve a value from the cache.

        Args:
            key (str):
                Cache key.

        Returns:
            Optional[bool]:
                - True/False if present
                - None if key is not found or expired

        Notes:
            - Must NOT raise an exception on cache miss.
            - Should be safe for concurrent access.
        """
        raise NotImplementedError

    @abstractmethod
    async def set(self, key: str, value: bool, ttl: int = 60) -> None:
        """
        Store a value in the cache.

        Args:
            key (str):
                Cache key.

            value (bool):
                Authorization result to cache.

            ttl (int):
                Time-to-live in seconds.

        Notes:
            - Implementations should handle TTL expiration internally.
            - Overwriting existing keys is allowed.
        """
        raise NotImplementedError

    @abstractmethod
    async def delete(self, key: str) -> None:
        """
        Remove a key from the cache.

        Args:
            key (str):
                Cache key to delete.

        Notes:
            - Should NOT raise an error if the key does not exist.
        """
        raise NotImplementedError

    @abstractmethod
    async def clear(self) -> None:
        """
        Clear all cache entries.

        Notes:
            - Primarily used for testing or administrative purposes.
            - Use with caution in production environments.
        """
        raise NotImplementedError

    # ------------------------------------------------------------------
    # Optional: many keys at once, for `AuthzEngine.bulk_enforce()`.
    # Override these if the backend can do it in one round trip.
    # ------------------------------------------------------------------

    async def get_many(self, keys: Sequence[str]) -> list[bool | None]:
        """`get()` for each key, in order."""
        return [await self.get(key) for key in keys]

    async def set_many_if_version(self, values: Mapping[str, bool], ttl: int, version: str) -> bool:
        """`set_if_version()` for several entries."""
        stored = [await self.set_if_version(k, v, ttl, version) for k, v in values.items()]
        return all(stored)

    # ------------------------------------------------------------------
    # Optional: refuse results that an invalidation has overtaken
    # ------------------------------------------------------------------

    async def version(self) -> str | None:
        """
        A marker that changes on every `delete`/`clear`/bulk delete.

        `AuthzEngine` reads it before asking OpenFGA and passes it to
        `set_if_version()` with the answer. Without it, a check that
        started before a revoke could finish after it and cache the old
        "allowed" again. `None` (the default) means the backend doesn't
        track versions: results are then only guarded against
        invalidations made by the same engine.
        """
        return None

    async def set_if_version(self, key: str, value: bool, ttl: int, version: str) -> bool:
        """
        `set()`, but only if `version()` still returns `version`. The
        comparison and the write must be atomic. Implement this together
        with `version()`. Returns whether the value was stored.
        """
        raise NotImplementedError
