"""
Regression coverage for REL-1/REL-2, against a real Redis instance.

`RedisTenantStore`/`RedisModelRegistry`'s own unit tests
(`tests/storage/test_redis_storage.py`) and `HybridTenantStore`'s
(`tests/storage/test_hybrid.py`) each use a bespoke fake shaped just for
that file — neither exercised the two real classes composed together
against a real `redis-py` client, which is exactly how the `set()`
signature mismatch (REL-1) and the undecoded-bytes bug (REL-2) shipped.
"""

import uuid

import pytest

from py_authz.cache.redis import RedisCache
from py_authz.control_plane.throttle import RedisCounter
from py_authz.storage.hybrid import HybridTenantStore
from py_authz.storage.redis import RedisModelRegistry, RedisTenantStore
from py_authz.utils.deps import redis_from_url

from .conftest import REDIS_URL, requires_redis


class InMemoryPg:
    """Stands in for `PostgresTenantStore` — Postgres isn't part of this
    live stack yet (see REL-3); Redis is the thing under test here."""

    def __init__(self):
        self._data: dict[str, str] = {}

    async def get(self, tenant_id: str) -> str | None:
        return self._data.get(tenant_id)

    async def set(self, tenant_id: str, store_id: str) -> None:
        self._data[tenant_id] = store_id


@requires_redis
@pytest.mark.asyncio
async def test_redis_tenant_store_round_trip_against_real_redis():
    store = RedisTenantStore(REDIS_URL)

    await store.set("t1", "store-1")
    result = await store.get("t1")

    assert result == "store-1"
    assert isinstance(result, str)  # not raw bytes — REL-2


@requires_redis
@pytest.mark.asyncio
async def test_redis_model_registry_round_trip_against_real_redis():
    registry = RedisModelRegistry(REDIS_URL)

    await registry.set("t1", "model-1")
    result = await registry.get("t1")

    assert result == "model-1"
    assert isinstance(result, str)


@requires_redis
@pytest.mark.asyncio
async def test_hybrid_store_composes_with_real_redis_tenant_store():
    """
    This is the exact composition REL-1 broke: `HybridTenantStore.set()`
    calls `redis_store.set(tenant_id, store_id, ex=300)` —
    `RedisTenantStore.set` previously had no `ex` parameter at all, so
    this raised `TypeError` against a real Redis the first time anything
    was written.
    """
    pg = InMemoryPg()
    redis_store = RedisTenantStore(REDIS_URL)
    store = HybridTenantStore(pg_store=pg, redis_store=redis_store)

    await store.set("t1", "store-1")

    assert await pg.get("t1") == "store-1"
    assert await redis_store.get("t1") == "store-1"

    # Served from the Redis cache without touching "Postgres" again.
    pg._data.clear()
    assert await store.get("t1") == "store-1"


@requires_redis
@pytest.mark.asyncio
async def test_cache_refuses_a_result_overtaken_by_an_invalidation():
    """The compare-and-set is a Lua script, which the unit tests' fake
    Redis can't run."""
    prefix = f"py_authz_test_{uuid.uuid4().hex}:"
    cache, replica = (RedisCache(REDIS_URL, prefix=prefix) for _ in range(2))
    try:
        assert await cache.version() == ""
        assert await cache.set_if_version("k", True, 60, "") is True
        assert await cache.get("k") is True
        assert 0 < await cache._client.ttl(f"{prefix}k") <= 60

        await replica.delete("k")

        assert await cache.set_if_version("k", True, 60, "") is False
        assert await cache.get("k") is None
        assert await cache.set_if_version("k", False, 60, await cache.version()) is True
        assert await cache.get("k") is False
    finally:
        await cache.clear()
        await cache._client.delete(f"version:{prefix}")
        await cache.close()
        await replica.close()


@requires_redis
@pytest.mark.asyncio
async def test_bulk_delete_by_several_prefixes():
    cache = RedisCache(REDIS_URL, prefix=f"py_authz_test_{uuid.uuid4().hex}:")
    try:
        for key in ("s1:a|1", "s1:b|1", "s1:c|1", "s2:a|1"):
            await cache.set(key, True)
        assert await cache.delete_by_prefixes(["s1:a|", "s1:b|"]) == 2
        assert await cache.get("s1:c|1") is True
        assert await cache.get("s2:a|1") is True
    finally:
        await cache.clear()
        await cache._client.delete(cache._version_key)
        await cache.close()


@requires_redis
@pytest.mark.asyncio
async def test_counter_always_expires():
    """Counting and expiry are one step, and a counter that an older
    version left without an expiry gets one."""
    client = redis_from_url(REDIS_URL)
    counter = RedisCounter(client, prefix=f"py_authz_test_{uuid.uuid4().hex}:")
    try:
        assert await counter.hit("a") == (1, 60)
        count, left = await counter.hit("a")
        assert count == 2
        assert 0 < left <= 60
        assert (await counter.peek("a"))[0] == 2

        await client.persist(counter._prefix + "a")
        assert await counter.hit("a") == (3, 60)
        assert 0 < await client.ttl(counter._prefix + "a") <= 60
    finally:
        await client.delete(counter._prefix + "a")
        await client.aclose()


@requires_redis
@pytest.mark.asyncio
async def test_many_keys_in_one_round_trip():
    cache = RedisCache(REDIS_URL, prefix=f"py_authz_test_{uuid.uuid4().hex}:")
    try:
        values = {f"k{i}": i % 2 == 0 for i in range(501)}
        version = await cache.version()
        assert await cache.set_many_if_version(values, 60, version) is True
        assert await cache.get_many([*values, "missing"]) == [*values.values(), None]
        assert 0 < await cache._client.ttl(cache._key("k500")) <= 60

        await cache.delete("k0")
        assert await cache.set_many_if_version({"k0": True}, 60, version) is False
        assert await cache.get("k0") is None
    finally:
        await cache.clear()
        await cache._client.delete(cache._version_key)
        await cache.close()
