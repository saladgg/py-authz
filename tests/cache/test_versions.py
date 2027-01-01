"""`version()`/`set_if_version()`: refusing results an invalidation overtook."""

import pytest

from py_authz.cache.memory import InMemoryCache
from py_authz.cache.redis import RedisCache
from tests.cache.test_base import _DelegatingCache
from tests.fake_redis import FakeRedis


@pytest.mark.asyncio
@pytest.mark.parametrize("make", [InMemoryCache, lambda: RedisCache(client=FakeRedis())])
@pytest.mark.parametrize(
    "invalidate",
    [
        lambda c: c.delete("other"),
        lambda c: c.clear(),
        lambda c: c.delete_by_prefix("other"),
    ],
)
async def test_set_if_version_refuses_after_any_invalidation(make, invalidate):
    cache = make()
    before = await cache.version()
    assert await cache.set_if_version("k", True, 60, before) is True
    assert await cache.get("k") is True

    await invalidate(cache)

    assert await cache.set_if_version("k2", True, 60, before) is False
    assert await cache.get("k2") is None
    assert await cache.set_if_version("k2", False, 60, await cache.version()) is True
    assert await cache.get("k2") is False


@pytest.mark.asyncio
async def test_redis_version_is_not_counted_or_cleared_as_an_entry():
    cache = RedisCache(client=FakeRedis())
    await cache.clear()
    version = await cache.version()
    assert version
    assert await cache.count_keys() == 0


@pytest.mark.asyncio
async def test_versions_are_optional_for_custom_caches():
    cache = _DelegatingCache()
    assert await cache.version() is None
    with pytest.raises(NotImplementedError):
        await cache.set_if_version("k", True, 60, "1")


@pytest.mark.asyncio
@pytest.mark.parametrize("prefixes", [[], ["a", ""]])
async def test_redis_refuses_an_empty_prefix(prefixes):
    with pytest.raises(ValueError, match="non-empty"):
        await RedisCache(client=FakeRedis()).delete_by_prefixes(prefixes)


@pytest.mark.asyncio
@pytest.mark.parametrize("make", [InMemoryCache, lambda: RedisCache(client=FakeRedis())])
async def test_many_keys_at_once(make):
    cache = make()
    values = {f"k{i}": i % 2 == 0 for i in range(501)}  # more than one Redis batch
    version = await cache.version()
    assert await cache.set_many_if_version(values, 60, version) is True
    assert await cache.get_many(["k1", "missing", "k500"]) == [False, None, True]

    await cache.delete("k0")
    assert await cache.set_many_if_version({"k0": True}, 60, version) is False
    assert await cache.get("k0") is None
