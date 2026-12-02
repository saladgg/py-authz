"""REL3-14: every Postgres-backed store can share one injected pool."""

import pytest

from py_authz.audit.postgres import PostgresAuditLogger, PostgresAuditQuery
from py_authz.control_plane.jobs import JobStore
from py_authz.control_plane.model_versions import ModelVersionStore
from py_authz.control_plane.operators import OperatorStore
from py_authz.control_plane.service_accounts import ServiceAccountStore
from py_authz.storage.postgres import PostgresModelRegistry, PostgresTenantStore

STORES = [
    PostgresTenantStore,
    PostgresModelRegistry,
    PostgresAuditLogger,
    PostgresAuditQuery,
    ServiceAccountStore,
    OperatorStore,
    ModelVersionStore,
    JobStore,
]


class FakePool:
    closed = False

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
@pytest.mark.parametrize("store_cls", STORES)
async def test_an_injected_pool_is_used_and_left_open(store_cls, monkeypatch):
    import asyncpg

    async def no_new_pools(*args, **kwargs):
        raise AssertionError("a store with an injected pool must not open its own")

    monkeypatch.setattr(asyncpg, "create_pool", no_new_pools)
    pool = FakePool()
    store = store_cls("", pool=pool)

    await store.connect()
    assert store._pool is pool
    await store.close()

    assert pool.closed is False


@pytest.mark.asyncio
@pytest.mark.parametrize("store_cls", STORES)
async def test_an_owned_pool_is_closed(store_cls, monkeypatch):
    import asyncpg

    pool = FakePool()

    async def create_pool(*args, **kwargs):
        return pool

    monkeypatch.setattr(asyncpg, "create_pool", create_pool)
    store = store_cls("postgres://x")

    await store.connect()
    await store.close()

    assert pool.closed is True
    assert store._pool is None
