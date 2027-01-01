"""DX3-19: `bulk_enforce` via `batch_check`, consistency and cache
behaviour, and the `Authz` query methods."""

import pytest

from py_authz.api import Authz
from py_authz.cache.memory import InMemoryCache
from py_authz.cache.redis import RedisCache
from py_authz.core.enforcement import AuthzEngine
from py_authz.core.exceptions import (
    AuthorizationDenied,
    ConfigurationError,
    ExternalServiceError,
    InvalidAuthzRequest,
    UpstreamRequestRejected,
)
from py_authz.core.types import AuthzRequest, Consistency, ContextualTuple, Identity, Resource
from py_authz.utils.breaker import CircuitBreaker
from tests.fake_redis import FakeRedis

ALICE = Identity(id="user:alice")


def req(i, *, user="user:alice", **kwargs) -> AuthzRequest:
    return AuthzRequest(
        identity=Identity(id=user), action="viewer", resource=Resource("doc", str(i)), **kwargs
    )


class BatchClient:
    store_id = "s1"

    def __init__(self, allowed=frozenset(), *, batch_error=None):
        self.allowed = set(allowed)
        self.batch_error = batch_error
        self.batches: list[tuple[list[dict], dict]] = []
        self.checks: list[dict] = []

    async def batch_check(self, checks, **kwargs):
        self.batches.append((checks, kwargs))
        if self.batch_error:
            raise self.batch_error
        return [
            UpstreamRequestRejected("bad", status_code=400)
            if c["object"] == "doc:bad"
            else c["object"] in self.allowed
            for c in checks
        ]

    async def check(self, user, relation, object, **kwargs):
        self.checks.append({"object": object, **kwargs})
        return object in self.allowed


class RecordingAudit:
    def __init__(self):
        self.events = []

    async def log(self, event):
        self.events.append(event)


@pytest.mark.asyncio
async def test_bulk_uses_cache_then_batch_check_in_input_order():
    cache = InMemoryCache()
    client = BatchClient(allowed={"doc:2"})
    audit = RecordingAudit()
    engine = AuthzEngine(fga_client=client, cache=cache, audit_logger=audit)
    await cache.set(req(0).cache_key(), True)

    requests = [
        req(0),
        req(1),
        req(2),
        req("bad"),
        req(
            3,
            context={"ip": "x"},
            contextual_tuples=(ContextualTuple("user:alice", "viewer", "doc:3"),),
        ),
        AuthzRequest(identity=Identity(id=""), action="viewer", resource=Resource("doc", "4")),
    ]
    results = await engine.bulk_enforce(requests)
    await engine.flush_audit_logs()

    assert [r.request for r in results] == requests
    assert [r.allowed for r in results] == [True, False, True, False, False, False]
    assert isinstance(results[3].error, UpstreamRequestRejected)
    assert isinstance(results[5].error, InvalidAuthzRequest)
    sent, kwargs = client.batches[0]
    assert [c["object"] for c in sent] == ["doc:1", "doc:2", "doc:bad", "doc:3"]
    assert sent[3]["context"] == {"ip": "x"}
    assert sent[3]["contextual_tuples"][0]["object"] == "doc:3"
    assert kwargs == {}
    # Fresh cacheable results are cached; the contextual one isn't.
    assert await cache.get(req(2).cache_key()) is True
    assert await cache.get(req(3).cache_key()) is None
    assert len(audit.events) == 4  # 1 cache hit + 3 decided


@pytest.mark.asyncio
async def test_all_cache_hits_skip_the_batch_and_higher_consistency_wins():
    cache = InMemoryCache()
    await cache.set(req(1).cache_key(), False)
    client = BatchClient()
    engine = AuthzEngine(fga_client=client, cache=cache)

    assert [r.allowed for r in await engine.bulk_enforce([req(1)])] == [False]
    assert client.batches == []

    await engine.bulk_enforce([req(1, consistency=Consistency.HIGHER_CONSISTENCY), req(2)])
    sent, kwargs = client.batches[0]
    assert [c["object"] for c in sent] == ["doc:1", "doc:2"]  # no cached answer for req(1)
    assert kwargs == {"consistency": Consistency.HIGHER_CONSISTENCY}


@pytest.mark.asyncio
async def test_a_failed_batch_marks_every_check_and_raise_on_denied_becomes_an_error():
    engine = AuthzEngine(fga_client=BatchClient(batch_error=ExternalServiceError("down")))
    results = await engine.bulk_enforce([req(1), req(2)])
    assert all(isinstance(r.error, ExternalServiceError) for r in results)

    rejected = UpstreamRequestRejected("bad model", status_code=400)
    results = await AuthzEngine(fga_client=BatchClient(batch_error=rejected)).bulk_enforce([req(1)])
    assert results[0].error is rejected

    strict = AuthzEngine(fga_client=BatchClient(allowed={"doc:1"}), raise_on_denied=True)
    results = await strict.bulk_enforce([req(1), req(2)])
    assert results[0].allowed is True
    assert isinstance(results[1].error, AuthorizationDenied)


@pytest.mark.asyncio
async def test_missing_batch_endpoint_falls_back_to_fan_out_once():
    client = BatchClient(
        allowed={"doc:1"}, batch_error=UpstreamRequestRejected("no route", status_code=404)
    )
    engine = AuthzEngine(fga_client=client)

    first = await engine.bulk_enforce([req(1), req(2)])
    second = await engine.bulk_enforce([req(1)])

    assert [r.allowed for r in first] == [True, False]
    assert [r.allowed for r in second] == [True]
    assert len(client.batches) == 1  # not retried after the 404
    assert engine._batch_check_supported is False


@pytest.mark.asyncio
async def test_higher_consistency_skips_the_cache_read_but_refreshes_it():
    cache = InMemoryCache()
    await cache.set(req(1).cache_key(), False)  # stale
    client = BatchClient(allowed={"doc:1"})
    engine = AuthzEngine(fga_client=client, cache=cache)

    assert await engine.enforce(req(1)) is False  # cached
    assert await engine.enforce(req(1, consistency=Consistency.HIGHER_CONSISTENCY)) is True
    assert client.checks[-1]["consistency"] is Consistency.HIGHER_CONSISTENCY
    assert await engine.enforce(req(1)) is True  # cache refreshed

    uncached = AuthzEngine(fga_client=client)
    await uncached.enforce(req(1, consistency=Consistency.MINIMIZE_LATENCY))
    assert client.checks[-1]["consistency"] is Consistency.MINIMIZE_LATENCY


# ----------------------------------------------------------------------
# Authz facade
# ----------------------------------------------------------------------


class QueryClient(BatchClient):
    def __init__(self, pages=()):
        super().__init__(allowed={"doc:1"})
        self.pages = list(pages)
        self.calls = []

    async def list_users(self, object, relation, user_filters, **kwargs):
        self.calls.append(("list_users", object, relation, user_filters, kwargs))
        return ["user:alice"]

    async def expand(self, relation, object, **kwargs):
        self.calls.append(("expand", relation, object, kwargs))
        return {"name": f"{object}#{relation}"}

    async def read_changes(self, **kwargs):
        self.calls.append(("read_changes", kwargs))
        return self.pages.pop(0)

    async def read_tuples(self, **kwargs):
        self.calls.append(("read_tuples", kwargs))
        return {"tuples": [], "continuation_token": None}


def _change(user):
    return {"operation": "write", "user": user, "relation": "viewer", "object": "doc:1"}


@pytest.mark.asyncio
async def test_authz_bulk_enforce_and_consistency_passthrough():
    client = QueryClient()
    authz = Authz(AuthzEngine(fga_client=client))

    results = await authz.bulk_enforce(
        [("viewer", ALICE, Resource("doc", "1")), ("viewer", ALICE, Resource("doc", "2"))],
        consistency=Consistency.HIGHER_CONSISTENCY,
    )
    assert [r.allowed for r in results] == [True, False]
    assert await authz.can("viewer", ALICE, Resource("doc", "1"), consistency="HIGHER_CONSISTENCY")
    with pytest.raises(AuthorizationDenied):
        await authz.require(
            "viewer", ALICE, Resource("doc", "2"), consistency=Consistency.HIGHER_CONSISTENCY
        )
    await authz.read_tuples(object="doc:1", consistency=Consistency.HIGHER_CONSISTENCY)
    await authz.read_tuples(object="doc:1")
    reads = [c[1] for c in client.calls if c[0] == "read_tuples"]
    assert reads[0]["consistency"] is Consistency.HIGHER_CONSISTENCY
    assert "consistency" not in reads[1]


@pytest.mark.asyncio
async def test_authz_list_users_and_expand():
    from py_authz.modeling.base import Relation

    client = QueryClient()
    authz = Authz(AuthzEngine(fga_client=client))

    assert await authz.list_users("viewer", Resource("doc", "1")) == ["user:alice"]
    await authz.list_users(
        Relation("viewer"),
        Resource("doc", "1"),
        ["group#member"],
        context={"a": 1},
        contextual_tuples=[ContextualTuple("user:b", "viewer", "doc:1")],
        consistency=Consistency.HIGHER_CONSISTENCY,
    )
    assert await authz.expand("viewer", Resource("doc", "1")) == {"name": "doc:1#viewer"}
    await authz.expand(Relation("owner"), Resource("doc", "1"), consistency="MINIMIZE_LATENCY")

    first, second = client.calls[0], client.calls[1]
    assert first[1:4] == ("doc:1", "viewer", ["user"]) and first[4] == {}
    assert second[3] == ["group#member"]
    assert second[4]["contextual_tuples"] == [
        {"user": "user:b", "relation": "viewer", "object": "doc:1"}
    ]
    assert second[4]["context"] == {"a": 1}
    assert client.calls[3] == ("expand", "owner", "doc:1", {"consistency": "MINIMIZE_LATENCY"})


@pytest.mark.asyncio
async def test_query_methods_need_a_capable_client():
    authz = Authz(AuthzEngine(fga_client=BatchClient()))
    with pytest.raises(ConfigurationError, match="list_users"):
        await authz.list_users("viewer", Resource("doc", "1"))


@pytest.mark.asyncio
async def test_invalidate_from_changes_drops_identities_then_purges_for_usersets():
    cache = InMemoryCache()
    engine = AuthzEngine(fga_client=QueryClient(), cache=cache, cache_namespace="s1")
    keys = {
        "alice": f"s1:{req(1, user='user:alice').cache_key()}",
        "bob": f"s1:{req(1, user='user:bob').cache_key()}",
        "carol": f"s1:{req(1, user='user:carol').cache_key()}",
    }
    for key in keys.values():
        await cache.set(key, True)
    client = QueryClient(
        pages=[
            {"changes": [_change("user:alice")], "continuation_token": "t1"},
            {"changes": [], "continuation_token": "t1"},
        ]
    )
    engine.fga_client = client
    authz = Authz(engine)

    token = await authz.invalidate_from_changes(page_size=1, start_time="2026-01-01T00:00:00Z")

    assert token == "t1"  # noqa: S105 — a dummy continuation token
    assert await cache.get(keys["alice"]) is None
    assert await cache.get(keys["bob"]) is True
    assert client.calls[0][1]["start_time"] == "2026-01-01T00:00:00Z"
    assert client.calls[1][1] == {
        "type": None,
        "page_size": 1,
        "continuation_token": "t1",
        "start_time": None,
    }

    client.pages = [{"changes": [_change("group:eng#member")], "continuation_token": None}]
    assert await authz.invalidate_from_changes("t1", type="doc") == "t1"
    assert await cache.get(keys["bob"]) is None
    assert await cache.get(keys["carol"]) is None


@pytest.mark.asyncio
async def test_sync_authz_forwards_consistency():
    from py_authz.sync import SyncAuthz

    client = QueryClient()
    with SyncAuthz(Authz(AuthzEngine(fga_client=client))) as sync:
        assert sync.can("viewer", ALICE, Resource("doc", "1"), consistency="HIGHER_CONSISTENCY")
        with pytest.raises(AuthorizationDenied):
            sync.require("viewer", ALICE, Resource("doc", "2"), consistency="HIGHER_CONSISTENCY")
    assert client.checks[-1]["consistency"] == "HIGHER_CONSISTENCY"


@pytest.mark.asyncio
async def test_identical_requests_are_checked_once_and_cached_in_one_round_trip():
    calls = []

    class Redis(FakeRedis):
        async def mget(self, keys):
            calls.append(("mget", len(keys)))
            return await super().mget(keys)

        async def eval(self, script, numkeys, *args):
            calls.append(("eval", numkeys - 1))
            return await super().eval(script, numkeys, *args)

    client = BatchClient(allowed={"doc:1"})
    engine = AuthzEngine(client, cache=RedisCache(client=Redis()))
    in_context = {"context": {"ip": "10.0.0.1"}}
    requests = [req(1), req(2), req(1), req(1, **in_context), req(1, **in_context)]

    results = await engine.bulk_enforce(requests)
    assert [r.allowed for r in results] == [True, False, True, True, True]
    assert [r.request for r in results] == requests
    # Requests with their own context are never merged.
    assert [len(checks) for checks, _ in client.batches] == [4]
    assert calls == [("mget", 2), ("eval", 2)]

    calls.clear()
    results = await engine.bulk_enforce([req(2), req(1), req(1)])
    assert [r.allowed for r in results] == [False, True, True]
    assert len(client.batches) == 1
    assert calls == [("mget", 2)]


@pytest.mark.asyncio
async def test_a_duplicate_asking_for_higher_consistency_gets_it():
    client = BatchClient(allowed={"doc:1"})
    engine = AuthzEngine(client)
    await engine.bulk_enforce([req(1), req(1, consistency=Consistency.HIGHER_CONSISTENCY)])
    ((checks, kwargs),) = client.batches
    assert len(checks) == 1
    assert kwargs == {"consistency": Consistency.HIGHER_CONSISTENCY}


@pytest.mark.asyncio
async def test_a_failed_check_fails_its_duplicates_and_is_not_cached():
    cache = InMemoryCache()
    results = await AuthzEngine(BatchClient(), cache=cache).bulk_enforce([req("bad"), req("bad")])
    assert all(isinstance(r.error, UpstreamRequestRejected) for r in results)
    assert not cache._store


@pytest.mark.asyncio
async def test_custom_caches_without_the_bulk_methods_still_work():
    class PlainCache:
        def __init__(self):
            self.data, self.on_set = {}, None

        async def get(self, key):
            return self.data.get(key)

        async def set(self, key, value, ttl=60):
            self.data[key] = value
            if self.on_set:
                self.on_set()

    cache, client = PlainCache(), BatchClient(allowed={"doc:1"})
    engine = AuthzEngine(client, cache=cache)
    for _ in range(2):
        results = await engine.bulk_enforce([req(1), req(2)])
        assert [r.allowed for r in results] == [True, False]
    assert len(client.batches) == 1

    # An invalidation between two writes stops the second.
    cache.data.clear()
    cache.on_set = lambda: setattr(engine, "_generation", engine._generation + 1)
    await engine.bulk_enforce([req(1), req(2)])
    assert len(cache.data) == 1


@pytest.mark.asyncio
async def test_a_suspended_cache_is_not_read_in_bulk():
    breaker = CircuitBreaker(threshold=1)
    breaker.failure()
    cache, client = InMemoryCache(), BatchClient(allowed={"doc:1"})
    engine = AuthzEngine(client, cache=cache, cache_breaker=breaker)
    assert [r.allowed for r in await engine.bulk_enforce([req(1)])] == [True]
    assert not cache._store


@pytest.mark.asyncio
@pytest.mark.parametrize("down", [False, True])
async def test_custom_caches_with_versions_but_no_bulk_methods(down):
    class VersionedCache:
        def __init__(self):
            self.data, self.reads = {}, 0

        async def get(self, key):
            self.reads += 1
            if down:
                raise ConnectionError
            return self.data.get(key)

        async def version(self):
            return "1"

        async def set_if_version(self, key, value, ttl, version):
            self.data[key] = value

    cache = VersionedCache()
    engine = AuthzEngine(BatchClient(allowed={"doc:1"}), cache=cache)
    results = await engine.bulk_enforce([req(1), req(2)])
    assert [r.allowed for r in results] == [True, False]
    assert cache.reads == (1 if down else 2)
    assert list(cache.data.values()) == ([] if down else [True, False])
