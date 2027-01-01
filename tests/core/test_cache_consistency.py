"""A cached decision must not outlive the invalidation meant to drop it,
and a failing cache must not make a successful write look failed."""

import asyncio

import pytest

from py_authz.api import Authz
from py_authz.cache import retry
from py_authz.cache.memory import InMemoryCache
from py_authz.cache.redis import RedisCache
from py_authz.core.enforcement import AuthzEngine
from py_authz.core.metrics import Metrics
from py_authz.core.types import Consistency, Identity, Resource
from py_authz.utils.breaker import CircuitBreaker
from tests.fake_redis import FakeRedis

ALICE = Identity(id="user:alice")
BOB = Identity(id="user:bob")
DOC = Resource(type="document", id="1")


class SlowFGA:
    """Reads the tuples when a check arrives, answers when `gate` opens."""

    store_id = "s1"

    def __init__(self, *tuples):
        self.tuples = set(tuples)
        self.gate = asyncio.Event()
        self.gate.set()
        self.started = asyncio.Event()
        self.checks = 0
        self.changes = []

    async def _answer(self, user, relation, object):
        self.checks += 1
        allowed = (user, relation, object) in self.tuples
        self.started.set()
        await self.gate.wait()
        return allowed

    async def check(self, user, relation, object, **_):
        return await self._answer(user, relation, object)

    async def write_tuples(self, writes=(), deletes=()):
        self.tuples |= {(t["user"], t["relation"], t["object"]) for t in writes}
        self.tuples -= {(t["user"], t["relation"], t["object"]) for t in deletes}

    async def read_changes(self, **_):
        return {"changes": self.changes, "continuation_token": "t1"}


class BatchFGA(SlowFGA):
    async def batch_check(self, checks, **_):
        return [await self._answer(c["user"], c["relation"], c["object"]) for c in checks]


class PlainCache:
    """A minimal custom cache: no `version()`, no bulk deletes."""

    def __init__(self):
        self.data = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, ttl=60):
        self.data[key] = value

    async def delete(self, key):
        self.data.pop(key, None)


VIEWER = ("user:alice", "viewer", "document:1")


async def _check(authz):
    return await authz.can("viewer", ALICE, DOC)


async def _fresh_check(authz):
    return await authz.can("viewer", ALICE, DOC, consistency=Consistency.HIGHER_CONSISTENCY)


async def _bulk(authz):
    return (await authz.bulk_enforce([("viewer", ALICE, DOC)]))[0].allowed


@pytest.mark.asyncio
@pytest.mark.parametrize("check", [_check, _fresh_check, _bulk])
@pytest.mark.parametrize(
    ("make_cache", "by_identity"),
    [(InMemoryCache, False), (InMemoryCache, True), (PlainCache, False)],
)
async def test_a_check_overtaken_by_a_revoke_is_not_cached(check, make_cache, by_identity):
    fga = BatchFGA(VIEWER)
    authz = Authz(AuthzEngine(fga, cache=make_cache(), invalidate_identity_on_write=by_identity))
    fga.gate.clear()
    overtaken = asyncio.create_task(check(authz))
    await fga.started.wait()
    await authz.revoke(ALICE, "viewer", DOC)
    fga.gate.set()
    await overtaken

    assert await _check(authz) is False


@pytest.mark.asyncio
async def test_a_check_after_a_revoke_does_not_join_one_from_before():
    fga = SlowFGA(VIEWER)
    authz = Authz(AuthzEngine(fga, cache=InMemoryCache()))
    fga.gate.clear()
    before = asyncio.create_task(_check(authz))
    await fga.started.wait()
    await authz.revoke(ALICE, "viewer", DOC)
    after = [asyncio.create_task(_check(authz)) for _ in range(5)]
    await asyncio.sleep(0.01)
    fga.gate.set()

    assert await before is True
    assert await asyncio.gather(*after) == [False] * 5
    assert fga.checks == 2  # the later ones still share one call


@pytest.mark.asyncio
async def test_a_revoke_on_another_replica_stops_an_overtaken_result():
    fga = SlowFGA(VIEWER)
    redis = FakeRedis()
    here, there = (Authz(AuthzEngine(fga, cache=RedisCache(client=redis))) for _ in range(2))
    fga.gate.clear()
    overtaken = asyncio.create_task(_check(here))
    await fga.started.wait()
    await there.revoke(ALICE, "viewer", DOC)
    fga.gate.set()
    await overtaken

    assert await _check(here) is False
    assert await _check(there) is False
    assert fga.checks == 2  # the second answer was cached and shared


# -- changes whose subject isn't a principal -----------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("subject", ["folder:x", "group:eng#member", "user:*"])
async def test_a_change_that_can_affect_anyone_purges_every_decision(subject):
    fga = SlowFGA(VIEWER)
    authz = Authz(AuthzEngine(fga, cache=InMemoryCache()))
    assert await _check(authz) is True
    fga.tuples.clear()
    fga.changes = [{"user": subject}]

    await authz.invalidate_from_changes("t0")

    assert await _check(authz) is False


@pytest.mark.asyncio
async def test_writing_a_parent_link_purges_when_invalidating_by_identity():
    fga = SlowFGA(VIEWER)
    authz = Authz(AuthzEngine(fga, cache=InMemoryCache(), invalidate_identity_on_write=True))
    assert await _check(authz) is True
    fga.tuples.clear()

    await authz.revoke(Identity(id="folder:x"), "parent", DOC)

    assert await _check(authz) is False


@pytest.mark.asyncio
async def test_principal_types_are_configurable():
    cache = InMemoryCache()
    engine = AuthzEngine(SlowFGA(), cache=cache, principal_types=["employee"])
    await cache.set("unrelated", True)
    await engine.invalidate_subjects(["employee:1"])
    assert await cache.get("unrelated") is True
    await engine.invalidate_subjects(["user:1"])
    assert await cache.get("unrelated") is None


# -- a cache that is down --------------------------------------------------


class FlakyCache(InMemoryCache):
    def __init__(self):
        super().__init__()
        self.down = True
        self.calls = []

    def _call(self, name):
        self.calls.append(name)
        if self.down:
            raise ConnectionError("cache is down")

    async def get(self, key):
        self._call("get")
        return await super().get(key)

    async def version(self):
        self._call("version")
        return await super().version()

    async def delete(self, key):
        self._call("delete")
        await super().delete(key)


class RecordingAuditLogger:
    def __init__(self):
        self.users = []

    async def log(self, event):
        self.users.append(event.user_id)


@pytest.fixture
def quick_retries(monkeypatch):
    real = retry.retry_async

    async def quick(func, **kwargs):
        return await real(func, **{**kwargs, "base_delay": 0.001})

    monkeypatch.setattr(retry, "retry_async", quick)


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["grant_many", "revoke_many"])
async def test_writes_succeed_and_are_audited_while_the_cache_is_down(operation, quick_retries):
    cache, audit, metrics = FlakyCache(), RecordingAuditLogger(), Metrics()
    engine = AuthzEngine(SlowFGA(), cache=cache, audit_logger=audit, metrics=metrics)
    authz = Authz(engine)

    await getattr(authz, operation)([(ALICE, "viewer", DOC), (BOB, "viewer", DOC)])
    await engine.flush_audit_logs()

    assert audit.users == ["user:alice", "user:bob"]
    assert metrics.counters["authz_cache_invalidation_failed_total"] == 1


@pytest.mark.asyncio
async def test_a_failed_invalidation_is_retried(quick_retries):
    fga, cache = SlowFGA(VIEWER), FlakyCache()
    cache.down = False
    engine = AuthzEngine(fga, cache=cache)
    authz = Authz(engine)
    assert await _check(authz) is True
    cache.down = True
    await authz.revoke(ALICE, "viewer", DOC)
    cache.down = False

    await asyncio.gather(*retry._retries)

    assert await _check(authz) is False
    assert not retry._retries


@pytest.mark.asyncio
async def test_retries_give_up_and_are_bounded(quick_retries, monkeypatch, caplog):
    cache = FlakyCache()
    engine = AuthzEngine(SlowFGA(), cache=cache)
    authz = Authz(engine)
    await authz.revoke(ALICE, "viewer", DOC)
    await asyncio.gather(*retry._retries)
    assert "cache_invalidation_gave_up" in caplog.text

    monkeypatch.setattr(retry, "MAX_RETRIES_IN_FLIGHT", 0)
    await authz.revoke(ALICE, "viewer", DOC)
    assert not retry._retries


@pytest.mark.asyncio
async def test_a_failing_cache_is_tried_once_per_request():
    cache = FlakyCache()
    authz = Authz(AuthzEngine(BatchFGA(VIEWER), cache=cache))

    assert await _check(authz) is True
    assert cache.calls == ["get"]

    cache.calls.clear()
    results = await authz.bulk_enforce([("viewer", ALICE, DOC), ("viewer", BOB, DOC)])
    assert [r.allowed for r in results] == [True, False]
    assert cache.calls == ["get"]


@pytest.mark.asyncio
async def test_a_version_that_cannot_be_read_only_skips_caching():
    fga, cache = SlowFGA(VIEWER), FlakyCache()
    authz = Authz(AuthzEngine(fga, cache=cache))
    # HIGHER_CONSISTENCY doesn't read the cache, so `version` fails first.
    assert await _fresh_check(authz) is True
    assert cache.calls == ["version"]
    assert not cache._store


@pytest.mark.asyncio
async def test_a_cache_that_keeps_failing_is_left_alone_then_retried():
    clock = [0.0]
    cache, metrics = FlakyCache(), Metrics()
    breaker = CircuitBreaker(threshold=3, cooldown=5, clock=lambda: clock[0])
    authz = Authz(AuthzEngine(SlowFGA(VIEWER), cache=cache, metrics=metrics, cache_breaker=breaker))
    for _ in range(10):
        assert await _check(authz) is True
    assert cache.calls == ["get"] * 3
    assert metrics.counters["authz_cache_suspended_total"] == 1
    assert await _fresh_check(authz) is True  # doesn't read, and doesn't try to store
    assert cache.calls == ["get"] * 3

    clock[0] = 5
    assert await _check(authz) is True
    assert await _check(authz) is True
    assert cache.calls == ["get"] * 4  # one attempt, still down

    clock[0] = 10
    cache.down = False
    assert await _check(authz) is True
    assert cache._store  # back in use


@pytest.mark.asyncio
async def test_a_cache_suspended_during_a_check_is_not_written_to():
    cache = FlakyCache()
    cache.down = False
    breaker = CircuitBreaker(threshold=1)
    fga = SlowFGA(VIEWER)
    authz = Authz(AuthzEngine(fga, cache=cache, cache_breaker=breaker))
    fga.gate.clear()
    checking = asyncio.create_task(_check(authz))
    await fga.started.wait()
    breaker.failure()
    fga.gate.set()
    assert await checking is True
    assert not cache._store


@pytest.mark.asyncio
@pytest.mark.parametrize("namespace", [None, "s1"])
async def test_many_principals_are_invalidated_in_one_scan(namespace):
    redis = FakeRedis()
    cache = RedisCache(client=redis)
    fga = SlowFGA()
    authz = Authz(
        AuthzEngine(fga, cache=cache, cache_namespace=namespace, invalidate_identity_on_write=True)
    )
    carol = Identity(id="user:carol")
    for user in (ALICE, BOB, carol):
        await authz.can("viewer", user, DOC)

    await authz.grant_many([(ALICE, "owner", DOC), (BOB, "owner", DOC)])

    assert len(redis.scan_counts) == 1
    assert await cache.count_keys() == 1  # carol's


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prefixes", "left"),
    [
        (["a:1", "a:12"], ["b:1"]),  # one starts with the other
        (["a:12", "b:"], ["a:1"]),  # nothing in common
    ],
)
async def test_several_prefixes_delete_all_and_only_their_keys(prefixes, left):
    cache = RedisCache(client=FakeRedis())
    for key in ("a:1", "a:12", "b:1"):
        await cache.set(key, True, 60)

    await cache.delete_by_prefixes(prefixes)

    assert [k for k in ("a:1", "a:12", "b:1") if await cache.get(k) is not None] == left


@pytest.mark.asyncio
async def test_principals_are_invalidated_one_by_one_without_a_bulk_delete():
    class PrefixCache(PlainCache):
        async def delete_by_prefix(self, prefix):
            for key in [k for k in self.data if k.startswith(prefix)]:
                del self.data[key]

    cache = PrefixCache()
    authz = Authz(AuthzEngine(SlowFGA(), cache=cache, invalidate_identity_on_write=True))
    await authz.can("viewer", ALICE, DOC)
    await authz.can("viewer", BOB, DOC)
    await authz.grant_many([(ALICE, "owner", DOC), (BOB, "owner", DOC)])
    assert cache.data == {}


@pytest.mark.asyncio
async def test_a_cache_is_suspended_without_metrics_too(caplog):
    authz = Authz(AuthzEngine(SlowFGA(VIEWER), cache=FlakyCache()))
    for _ in range(5):
        assert await _check(authz) is True
    assert caplog.text.count("cache_suspended") == 1
