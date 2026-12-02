"""DX3-22: `PostgresAuditQuery.purge()` / `count_before()` (SQL shape;
the live suite runs it against a real table)."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime

import pytest

from py_authz.audit import postgres as audit_pg_module
from py_authz.audit.postgres import PostgresAuditQuery
from py_authz.core.exceptions import ConfigurationError

CUTOFF = datetime(2026, 1, 1, tzinfo=UTC)


class FakePool:
    def __init__(self, deletes=(), count=0):
        self.deletes = list(deletes)
        self.count = count
        self.calls: list[tuple] = []

    @asynccontextmanager
    async def acquire(self, timeout=None):
        yield self

    async def execute(self, sql, *args, timeout=None):
        self.calls.append(("execute", sql, args, timeout))
        return f"DELETE {self.deletes.pop(0)}"

    async def fetchval(self, sql, *args, timeout=None):
        self.calls.append(("fetchval", sql, args, timeout))
        return self.count


def _query(pool) -> PostgresAuditQuery:
    return PostgresAuditQuery("postgres://fake", pool=pool)


@pytest.mark.asyncio
async def test_purge_deletes_in_batches_until_a_short_one():
    pool = FakePool(deletes=[2, 2, 1])

    deleted = await _query(pool).purge(CUTOFF, batch_size=2)

    assert deleted == 5
    assert len(pool.calls) == 3
    _, sql, args, timeout = pool.calls[0]
    assert 'WHERE "timestamp" < $1 ORDER BY "timestamp" LIMIT $2' in sql
    assert args == (CUTOFF, 2)
    assert timeout == 60.0


@pytest.mark.asyncio
async def test_purge_scopes_to_a_tenant_and_honours_max_batches(monkeypatch):
    slept = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr(audit_pg_module.asyncio, "sleep", fake_sleep)
    pool = FakePool(deletes=[3, 3, 3])

    deleted = await _query(pool).purge(
        CUTOFF, tenant_id="acme", batch_size=3, max_batches=2, pause=0.5
    )

    assert deleted == 6
    _, sql, args, _ = pool.calls[0]
    assert "tenant_id = $2" in sql and "LIMIT $3" in sql
    assert args == (CUTOFF, "acme", 3)
    assert slept == [0.5, 0.5]


@pytest.mark.asyncio
async def test_count_before_and_validation():
    pool = FakePool(count=42)
    query = _query(pool)

    assert await query.count_before(CUTOFF, tenant_id="acme") == 42
    _, sql, args, _ = pool.calls[0]
    assert sql.startswith("SELECT count(*) FROM audit_logs WHERE")
    assert args == (CUTOFF, "acme")

    with pytest.raises(ConfigurationError):
        await query.purge(CUTOFF, batch_size=0)
