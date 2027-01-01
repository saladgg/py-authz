import asyncio

import pytest

import py_authz.api as api_module
from py_authz.api import MultiTenantAuthz
from py_authz.core.exceptions import TenantNotFoundError


class FakeResolver:
    def __init__(self, mapping: dict[str, str], error: Exception | None = None):
        self.mapping = mapping
        self.error = error
        self.calls: list[str] = []

    async def resolve(self, tenant_id: str) -> str:
        self.calls.append(tenant_id)
        if self.error:
            raise self.error
        return self.mapping[tenant_id]


class FakeManager:
    def __init__(self):
        self.provisioned: list[str] = []

    async def provision(self, tenant_id: str) -> str:
        self.provisioned.append(tenant_id)
        return f"store-for-{tenant_id}"


class FakeFGAClient:
    instances: list["FakeFGAClient"] = []

    def __init__(self, *, api_url, store_id, model_id):
        self.api_url = api_url
        self.store_id = store_id
        self.model_id = model_id
        self.closed = False
        FakeFGAClient.instances.append(self)

    @classmethod
    def for_tenant(cls, *, api_url, store_id=None, model_id=None, **kwargs):
        return cls(api_url=api_url, store_id=store_id, model_id=model_id)

    async def aclose(self) -> None:
        self.closed = True


class RecordingAuditLogger:
    def __init__(self):
        self.events: list = []

    async def log(self, event):
        self.events.append(event)


class FakeConnection:
    """`OpenFGAConnection` stand-in. Its clients record `aclose()` (which
    real views ignore) so tests can see that `Authz.aclose()` ran."""

    def __init__(self, api_url, **kwargs):
        self.api_url = api_url
        self.closed = False

    def client(self, store_id=None, model_id=None):
        return FakeFGAClient(api_url=self.api_url, store_id=store_id, model_id=model_id)

    async def aclose(self):
        self.closed = True


@pytest.fixture(autouse=True)
def patch_fga_client(monkeypatch):
    FakeFGAClient.instances = []
    monkeypatch.setattr(api_module, "OpenFGAConnection", FakeConnection)


@pytest.mark.asyncio
async def test_for_tenant_resolves_and_builds_authz():
    resolver = FakeResolver({"t1": "store-1"})

    mt = MultiTenantAuthz(api_url="http://fake", tenant_resolver=resolver)

    authz = await mt.for_tenant("t1")

    assert authz is not None
    assert resolver.calls == ["t1"]
    assert FakeFGAClient.instances[0].store_id == "store-1"
    assert FakeFGAClient.instances[0].model_id is None  # store's latest model


@pytest.mark.asyncio
async def test_global_model_id_is_deprecated_but_still_applied():
    """ARCH3-13: one model id can't be right for every store."""
    with pytest.warns(DeprecationWarning, match="model_registry"):
        mt = MultiTenantAuthz(
            api_url="http://fake", model_id="model-1", tenant_resolver=FakeResolver({"t1": "s1"})
        )

    await mt.for_tenant("t1")

    assert FakeFGAClient.instances[0].model_id == "model-1"


@pytest.mark.asyncio
async def test_for_tenant_caches_authz_instance():
    resolver = FakeResolver({"t1": "store-1"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    first = await mt.for_tenant("t1")
    second = await mt.for_tenant("t1")

    assert first is second
    # resolver only called on first access
    assert resolver.calls == ["t1"]


@pytest.mark.asyncio
async def test_for_tenant_auto_provisions_on_tenant_not_found():
    resolver = FakeResolver({}, error=TenantNotFoundError("unknown"))
    manager = FakeManager()

    mt = MultiTenantAuthz(
        api_url="http://fake",
        model_id=None,
        tenant_resolver=resolver,
        tenant_manager=manager,
    )

    authz = await mt.for_tenant("t-new")

    assert authz is not None
    assert manager.provisioned == ["t-new"]
    assert FakeFGAClient.instances[0].store_id == "store-for-t-new"


@pytest.mark.asyncio
async def test_for_tenant_reraises_when_no_manager():
    resolver = FakeResolver({}, error=TenantNotFoundError("unknown"))

    mt = MultiTenantAuthz(
        api_url="http://fake",
        model_id=None,
        tenant_resolver=resolver,
    )

    with pytest.raises(TenantNotFoundError):
        await mt.for_tenant("t-unknown")


@pytest.mark.asyncio
async def test_for_tenant_does_not_auto_provision_on_arbitrary_resolver_error():
    """
    Regression test for SEC-4: a resolver failure that is NOT
    `TenantNotFoundError` (e.g. a transient DB/network error) must
    propagate as a hard failure, even when a `tenant_manager` is
    configured — it must never be silently reinterpreted as "this tenant
    doesn't exist yet" and trigger auto-provisioning of a new store.
    """
    resolver = FakeResolver({}, error=RuntimeError("db connection reset"))
    manager = FakeManager()

    mt = MultiTenantAuthz(
        api_url="http://fake",
        model_id=None,
        tenant_resolver=resolver,
        tenant_manager=manager,
    )

    with pytest.raises(RuntimeError, match="db connection reset"):
        await mt.for_tenant("t-existing")

    assert manager.provisioned == []
    assert FakeFGAClient.instances == []


@pytest.mark.asyncio
async def test_aclose_closes_every_cached_tenant_client():
    """
    Regression test for REL-7: `MultiTenantAuthz` previously had no way to
    release the `OpenFGAClient`s (and their `httpx.AsyncClient` connection
    pools) it accumulates as it resolves more tenants — a real socket leak
    in any long-running process serving more than a handful of tenants.
    """
    resolver = FakeResolver({"t1": "store-1", "t2": "store-2"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    await mt.for_tenant("t1")
    await mt.for_tenant("t2")
    assert len(FakeFGAClient.instances) == 2

    await mt.aclose()

    assert all(client.closed for client in FakeFGAClient.instances)
    assert mt._cache == {}


@pytest.mark.asyncio
async def test_aclose_on_empty_cache_is_a_noop():
    resolver = FakeResolver({})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    await mt.aclose()  # must not raise

    assert mt._cache == {}


@pytest.mark.asyncio
async def test_authz_aclose_closes_underlying_fga_client():
    resolver = FakeResolver({"t1": "store-1"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    authz = await mt.for_tenant("t1")
    await authz.aclose()

    assert FakeFGAClient.instances[0].closed is True


@pytest.mark.asyncio
async def test_authz_aclose_tolerates_a_client_with_no_aclose():
    """
    `Authz.aclose()` must not assume every `fga_client` implements
    `aclose()` — a caller could hand `AuthzEngine` an arbitrary
    duck-typed client that only implements `check()`.
    """
    from py_authz.api import Authz
    from py_authz.core.enforcement import AuthzEngine

    class ClientWithoutAclose:
        async def check(self, *args, **kwargs):
            return True

    authz = Authz(AuthzEngine(fga_client=ClientWithoutAclose()))

    await authz.aclose()  # must not raise


# ----------------------------------------------------------------------
# Regression coverage for ARCH2-3 / SEC2-4: `MultiTenantAuthz` previously
# never forwarded `cache`/`audit_logger`/`metrics`/`raise_on_denied` into
# the `AuthzEngine`s it builds, so every tenant got none of those
# capabilities regardless of what was configured on `MultiTenantAuthz`
# itself. When a `cache` *is* forwarded, it must be namespaced per-tenant
# (by `store_id`) so it's safe to share one cache across every tenant.
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_for_tenant_forwards_cache_audit_logger_metrics_and_raise_on_denied():
    from py_authz.cache.memory import InMemoryCache
    from py_authz.core.metrics import Metrics

    resolver = FakeResolver({"t1": "store-1"})
    cache = InMemoryCache()
    audit_logger = RecordingAuditLogger()
    metrics = Metrics()

    mt = MultiTenantAuthz(
        api_url="http://fake",
        model_id=None,
        tenant_resolver=resolver,
        cache=cache,
        audit_logger=audit_logger,
        metrics=metrics,
        raise_on_denied=True,
    )

    authz = await mt.for_tenant("t1")

    assert authz._engine.cache is cache
    assert authz._engine.audit_logger is audit_logger
    assert authz._engine.metrics is metrics
    assert authz._engine.raise_on_denied is True


@pytest.mark.asyncio
async def test_for_tenant_namespaces_cache_by_resolved_store_id():
    resolver = FakeResolver({"t1": "store-1", "t2": "store-2"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    authz_t1 = await mt.for_tenant("t1")
    authz_t2 = await mt.for_tenant("t2")

    assert authz_t1._engine.cache_namespace == "store-1"
    # ARCH3-16: audit events carry the tenant id, not just the store id.
    assert authz_t1._engine.tenant_id == "t1"
    assert authz_t2._engine.tenant_id == "t2"
    assert authz_t2._engine.cache_namespace == "store-2"


@pytest.mark.asyncio
async def test_for_tenant_concurrent_first_resolution_constructs_exactly_one_client():
    """
    Regression test for ARCH2-9: concurrent first-callers for the same
    never-yet-cached tenant used to each independently resolve/provision/
    construct their own `OpenFGAClient` — all but the last writer to
    `self._cache` silently discarded (and never closed). A lock around
    the whole check-then-act sequence must make them share one result.
    """
    resolver = FakeResolver({"t1": "store-1"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    results = await asyncio.gather(*(mt.for_tenant("t1") for _ in range(10)))

    assert len(FakeFGAClient.instances) == 1
    assert all(authz is results[0] for authz in results)
    assert resolver.calls == ["t1"]  # resolved exactly once, not 10 times


@pytest.mark.asyncio
async def test_for_tenant_evicts_least_recently_used_tenant_when_over_cap():
    """
    Regression test for SEC2-3: `MultiTenantAuthz`'s tenant cache used to
    be entirely unbounded by design — combined with tenant
    auto-provisioning accepting any caller-supplied `tenant_id`, an
    attacker-controlled stream of distinct tenant IDs could grow process
    memory/socket count without bound. `max_cached_tenants` now evicts
    the least-recently-used tenant (closing its `Authz`) once the cache
    would otherwise grow past it.
    """
    resolver = FakeResolver({"t1": "store-1", "t2": "store-2", "t3": "store-3"})
    mt = MultiTenantAuthz(
        api_url="http://fake",
        model_id=None,
        tenant_resolver=resolver,
        max_cached_tenants=2,
    )

    authz_t1 = await mt.for_tenant("t1")
    await mt.for_tenant("t2")
    await mt.for_tenant("t3")  # over the cap of 2 -> evicts t1 (least recently used)

    await asyncio.sleep(0)  # let the background eviction close() run

    assert list(mt._cache.keys()) == ["t2", "t3"]
    assert FakeFGAClient.instances[0].closed is True  # t1's client
    assert authz_t1 not in mt._cache.values()


@pytest.mark.asyncio
async def test_for_tenant_lru_touch_protects_recently_used_tenant_from_eviction():
    resolver = FakeResolver({"t1": "store-1", "t2": "store-2", "t3": "store-3"})
    mt = MultiTenantAuthz(
        api_url="http://fake",
        model_id=None,
        tenant_resolver=resolver,
        max_cached_tenants=2,
    )

    await mt.for_tenant("t1")
    await mt.for_tenant("t2")
    await mt.for_tenant("t1")  # touch t1 again -> t2 becomes least-recently-used
    await mt.for_tenant("t3")  # evicts t2, not t1

    await asyncio.sleep(0)

    assert list(mt._cache.keys()) == ["t1", "t3"]


@pytest.mark.asyncio
async def test_max_cached_tenants_none_disables_eviction():
    """Backward compatibility: the old unbounded-by-default behavior is
    still available as an explicit opt-in."""
    resolver = FakeResolver({"t1": "store-1", "t2": "store-2", "t3": "store-3"})
    mt = MultiTenantAuthz(
        api_url="http://fake",
        model_id=None,
        tenant_resolver=resolver,
        max_cached_tenants=None,
    )

    await mt.for_tenant("t1")
    await mt.for_tenant("t2")
    await mt.for_tenant("t3")

    assert len(mt._cache) == 3
    assert all(not c.closed for c in FakeFGAClient.instances)


@pytest.mark.asyncio
async def test_for_tenant_defaults_leave_engine_capabilities_unconfigured():
    """Backward compatibility: no new kwargs given -> same as before."""
    resolver = FakeResolver({"t1": "store-1"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    authz = await mt.for_tenant("t1")

    assert authz._engine.cache is None
    assert authz._engine.audit_logger is None
    assert authz._engine.metrics is None
    assert authz._engine.raise_on_denied is False


@pytest.mark.asyncio
async def test_evict_closes_the_cached_client_and_forces_re_resolution():
    """Regression test for REL3-4: after a tenant is deprovisioned and
    recreated under a new store, the cached instance must not keep
    routing to the deleted store."""
    resolver = FakeResolver({"t1": "store-old"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)
    old = await mt.for_tenant("t1")

    resolver.mapping["t1"] = "store-new"
    assert await mt.evict("t1") is True

    assert FakeFGAClient.instances[0].closed
    new = await mt.for_tenant("t1")
    assert new is not old
    assert new._engine.fga_client.store_id == "store-new"


@pytest.mark.asyncio
async def test_evict_of_an_uncached_tenant_is_a_noop():
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=FakeResolver({}))
    assert await mt.evict("never-seen") is False


@pytest.mark.asyncio
async def test_authz_aclose_flushes_in_flight_audit_writes_first():
    """REL3-8: shutdown used to close everything without awaiting
    background audit writes, dropping e.g. a just-made grant's audit row
    (with its reason/actor)."""
    from py_authz.api import Authz
    from py_authz.core.enforcement import AuthzEngine
    from py_authz.core.types import Identity, Resource

    landed = []
    gate = asyncio.Event()

    class SlowAuditLogger:
        async def log(self, event):
            await gate.wait()
            landed.append(event)

    class AllowClient:
        store_id = "s"

        async def check(self, **kwargs):
            return True

        async def aclose(self):
            pass

    authz = Authz(AuthzEngine(fga_client=AllowClient(), audit_logger=SlowAuditLogger()))
    await authz.can("viewer", Identity(id="user:1"), Resource(type="doc", id="1"))
    asyncio.get_running_loop().call_later(0.01, gate.set)

    await authz.aclose()

    assert len(landed) == 1


@pytest.mark.asyncio
async def test_authz_aclose_with_zero_flush_timeout_skips_waiting_for_audit_writes():
    """`flush_audit_timeout=0` is the documented "don't wait" switch: the
    client is closed immediately, without awaiting a pending audit write."""
    from py_authz.api import Authz
    from py_authz.core.enforcement import AuthzEngine
    from py_authz.core.types import Identity, Resource

    landed = []
    gate = asyncio.Event()

    class SlowAuditLogger:
        async def log(self, event):
            await gate.wait()
            landed.append(event)

    client = FakeFGAClient(api_url="http://fake", store_id="s", model_id=None)

    async def check(**kwargs):
        return True

    client.check = check
    authz = Authz(AuthzEngine(fga_client=client, audit_logger=SlowAuditLogger()))
    await authz.can("viewer", Identity(id="user:1"), Resource(type="doc", id="1"))

    await authz.aclose(flush_audit_timeout=0)

    assert client.closed is True
    assert landed == []  # the audit write was not awaited
    gate.set()
    await authz._engine.flush_audit_logs()  # let the background write finish cleanly
    assert len(landed) == 1


@pytest.mark.asyncio
async def test_aclose_waits_for_in_flight_lru_eviction_closes():
    """An eviction close scheduled in the background (see `for_tenant()`)
    must have finished by the time `aclose()` returns."""
    resolver = FakeResolver({"t1": "store-1", "t2": "store-2"})
    mt = MultiTenantAuthz(
        api_url="http://fake", model_id=None, tenant_resolver=resolver, max_cached_tenants=1
    )

    await mt.for_tenant("t1")
    await mt.for_tenant("t2")  # evicts t1; its close is only scheduled, not yet run
    t1_client = FakeFGAClient.instances[0]
    assert t1_client.closed is False

    await mt.aclose()

    assert t1_client.closed is True
    assert all(c.closed for c in FakeFGAClient.instances)


@pytest.mark.asyncio
async def test_for_tenant_waiter_reuses_the_instance_resolved_while_it_waited_for_the_lock():
    """ARCH2-9's re-check under the lock: a caller that misses the cache,
    then waits on the lock while another caller is mid-resolution, must
    reuse that caller's result rather than resolving the tenant again."""

    class SlowResolver(FakeResolver):
        async def resolve(self, tenant_id: str) -> str:
            await asyncio.sleep(0)  # yield while holding the resolution lock
            return await super().resolve(tenant_id)

    resolver = SlowResolver({"t1": "store-1"})
    mt = MultiTenantAuthz(api_url="http://fake", model_id=None, tenant_resolver=resolver)

    first, second = await asyncio.gather(mt.for_tenant("t1"), mt.for_tenant("t1"))

    assert first is second
    assert resolver.calls == ["t1"]
    assert len(FakeFGAClient.instances) == 1


# ----------------------------------------------------------------------
# ARCH3-11: one shared connection; eviction never closes it
# ----------------------------------------------------------------------


def test_requires_a_connection_or_an_api_url():
    from py_authz.core.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError, match="connection or an api_url"):
        MultiTenantAuthz(tenant_resolver=FakeResolver({}))


@pytest.mark.asyncio
async def test_aclose_closes_only_a_connection_it_opened():
    own = MultiTenantAuthz(api_url="http://fake", tenant_resolver=FakeResolver({}))
    await own.aclose()
    assert own.connection.closed is True

    shared = FakeConnection("http://shared")
    borrowed = MultiTenantAuthz(connection=shared, tenant_resolver=FakeResolver({"t1": "s1"}))
    await borrowed.for_tenant("t1")
    await borrowed.aclose()
    assert shared.closed is False
    assert FakeFGAClient.instances[0].api_url == "http://shared"


@pytest.mark.asyncio
async def test_evicted_tenant_still_held_by_a_request_keeps_working():
    """The REPRODUCED ARCH3-11 bug, against the real client and
    connection: with `max_cached_tenants=1`, fetch `a`, fetch `b` (evicts
    `a`), then `a.enforce()` raised "client has been closed"."""
    import httpx

    from py_authz.clients.openfga import OpenFGAConnection
    from py_authz.core.types import Identity, Resource

    stores_seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        stores_seen.append(request.url.path.split("/")[2])
        return httpx.Response(200, json={"allowed": True})

    http = httpx.AsyncClient(base_url="http://fga", transport=httpx.MockTransport(handler))
    async with OpenFGAConnection("http://fga", http_client=http) as connection:
        mt = MultiTenantAuthz(
            connection=connection,
            tenant_resolver=FakeResolver({"a": "store-a", "b": "store-b"}),
            max_cached_tenants=1,
        )
        a = await mt.for_tenant("a")
        b = await mt.for_tenant("b")
        await asyncio.sleep(0)  # let a's background eviction run

        user, doc = Identity(id="user:1"), Resource(type="doc", id="1")
        assert await a.can("viewer", user, doc) is True
        assert await b.can("viewer", user, doc) is True
        await mt.aclose()
        assert http.is_closed is False  # the connection's owner closes it

    assert stores_seen == ["store-a", "store-b"]
    assert http.is_closed is True


# ----------------------------------------------------------------------
# ARCH3-13: per-tenant model pinning from the model registry
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pins_each_tenant_to_its_registry_model():
    from py_authz.core.model_registry import InMemoryModelRegistry

    registry = InMemoryModelRegistry()
    await registry.set("t1", "model-t1")
    mt = MultiTenantAuthz(
        api_url="http://fake",
        tenant_resolver=FakeResolver({"t1": "s1", "t2": "s2"}),
        model_registry=registry,
    )

    t1 = await mt.for_tenant("t1")
    t2 = await mt.for_tenant("t2")

    assert t1._engine.fga_client.model_id == "model-t1"
    assert t2._engine.fga_client.model_id is None  # unpinned: latest


@pytest.mark.asyncio
async def test_pin_refreshes_after_the_interval_so_replicas_pick_up_migrations():
    from py_authz.core.model_registry import InMemoryModelRegistry

    registry = InMemoryModelRegistry()
    await registry.set("t1", "model-1")
    mt = MultiTenantAuthz(
        api_url="http://fake",
        tenant_resolver=FakeResolver({"t1": "s1"}),
        model_registry=registry,
        pin_refresh_interval=60,
    )
    now = [1000.0]
    mt._clock = lambda: now[0]

    authz = await mt.for_tenant("t1")
    await registry.set("t1", "model-2")  # a migration on another replica

    now[0] += 59
    assert (await mt.for_tenant("t1"))._engine.fga_client.model_id == "model-1"

    now[0] += 1
    assert await mt.for_tenant("t1") is authz
    assert authz._engine.fga_client.model_id == "model-2"


@pytest.mark.asyncio
async def test_pin_refresh_failure_keeps_the_current_pin():
    from py_authz.core.model_registry import InMemoryModelRegistry

    class FlakyRegistry(InMemoryModelRegistry):
        fail = False

        async def get(self, tenant_id):
            if self.fail:
                raise ConnectionError("registry down")
            return await super().get(tenant_id)

    registry = FlakyRegistry()
    await registry.set("t1", "model-1")
    mt = MultiTenantAuthz(
        api_url="http://fake",
        tenant_resolver=FakeResolver({"t1": "s1"}),
        model_registry=registry,
        pin_refresh_interval=0,
    )

    authz = await mt.for_tenant("t1")
    registry.fail = True

    assert await mt.for_tenant("t1") is authz
    assert authz._engine.fga_client.model_id == "model-1"


@pytest.mark.asyncio
async def test_pin_refresh_disabled_reads_the_pin_only_on_resolution():
    from py_authz.core.model_registry import InMemoryModelRegistry

    registry = InMemoryModelRegistry()
    await registry.set("t1", "model-1")
    mt = MultiTenantAuthz(
        api_url="http://fake",
        tenant_resolver=FakeResolver({"t1": "s1"}),
        model_registry=registry,
        pin_refresh_interval=None,
    )

    authz = await mt.for_tenant("t1")
    await registry.set("t1", "model-2")
    await mt.for_tenant("t1")
    assert authz._engine.fga_client.model_id == "model-1"

    await mt.evict("t1")
    assert (await mt.for_tenant("t1"))._engine.fga_client.model_id == "model-2"


@pytest.mark.asyncio
async def test_engine_options_reach_every_tenant():
    mt = MultiTenantAuthz(
        api_url="http://fake",
        tenant_resolver=FakeResolver({"t1": "s1", "t2": "s2"}),
        cache_ttl=5,
        invalidate_identity_on_write=True,
        principal_types=("staff",),
    )
    engines = [(await mt.for_tenant(t))._engine for t in ("t1", "t2")]
    for engine in engines:
        assert engine.cache_ttl == 5
        assert engine.invalidate_identity_on_write is True
        assert engine._is_principal("staff:1")
        assert not engine._is_principal("user:1")
    # They share the cache, so they agree on whether it's down.
    assert engines[0]._cache_breaker is engines[1]._cache_breaker


@pytest.mark.asyncio
async def test_a_slow_tenant_does_not_hold_up_the_others():
    """One lock for every tenant used to resolve cold ones one by one."""
    release = asyncio.Event()

    class SlowForOne(FakeResolver):
        async def resolve(self, tenant_id):
            if tenant_id == "slow":
                await release.wait()
            return await super().resolve(tenant_id)

    mt = MultiTenantAuthz(
        api_url="http://fake", tenant_resolver=SlowForOne({"slow": "s1", "quick": "s2"})
    )
    slow = asyncio.create_task(mt.for_tenant("slow"))
    await asyncio.sleep(0)
    await asyncio.wait_for(mt.for_tenant("quick"), 1)
    assert not slow.done()
    # Evicting it waits, so the old store can't be cached afterwards.
    evicting = asyncio.create_task(mt.evict("slow"))
    release.set()
    await slow
    assert await evicting is True
    assert list(mt._cache) == ["quick"]
    del slow, evicting
    assert len(mt._resolution_locks) == 0
