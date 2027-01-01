"""
Fixtures shared by tests that talk to a REAL OpenFGA / Keycloak / Redis
instance rather than a mock.

This is the suite DX-9 in
`docs/todos/04_developer_experience_and_testing.md` calls for: nothing
elsewhere in this repo's tests ever exercises the actual HTTP/wire
response shapes these dependencies return — every other test mocks them.
That gap is exactly how bugs like ARCH-1 (`ModelSync` reading a field name
that only exists on OpenFGA's *write* response, never its *list*
response) and REL-1/REL-2 (`HybridTenantStore`/`RedisTenantStore`'s
signature and bytes-decoding mismatches) shipped undetected — each is
covered here specifically because a mock of the dependency was more
forgiving than the real thing.

Run via `make test-integration` (boots `docker-compose.yml`'s
`openfga`/`keycloak`/`redis`/`postgres` services, waits for them, then
runs this directory), or manually:

    docker compose up -d openfga keycloak redis postgres
    export FGA_API_URL=http://localhost:8082
    export KEYCLOAK_ISSUER=http://localhost:8081/realms/py-authz
    export KEYCLOAK_AUDIENCE=py-authz-demo
    export REDIS_URL=redis://localhost:6380/0
    export POSTGRES_DSN=postgres://py_authz:py_authz@localhost:5433/py_authz
    uv run pytest tests/live -q --no-cov

Every test here is skipped (not failed, not collected as an error) when
its required env var isn't set, so plain `pytest`/`make test` stays fast
and fully offline by default.
"""

import asyncio
import contextlib
import os
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

from py_authz.clients.openfga import OpenFGAClient
from py_authz.core.exceptions import InvalidAuthzRequest

sys.path.insert(0, str(Path(__file__).parents[2] / "scripts"))

FGA_API_URL = os.environ.get("FGA_API_URL")
KEYCLOAK_ISSUER = os.environ.get("KEYCLOAK_ISSUER")
KEYCLOAK_AUDIENCE = os.environ.get("KEYCLOAK_AUDIENCE", "py-authz-demo")
REDIS_URL = os.environ.get("REDIS_URL")
POSTGRES_DSN = os.environ.get("POSTGRES_DSN")

requires_openfga = pytest.mark.skipif(
    not FGA_API_URL,
    reason=(
        "Set FGA_API_URL to a running OpenFGA instance to run this test "
        "(see `make test-integration`)."
    ),
)

requires_keycloak = pytest.mark.skipif(
    not KEYCLOAK_ISSUER,
    reason=(
        "Set KEYCLOAK_ISSUER to a running Keycloak realm to run this test "
        "(see `make test-integration`)."
    ),
)

requires_redis = pytest.mark.skipif(
    not REDIS_URL,
    reason=(
        "Set REDIS_URL to a running Redis instance to run this test (see `make test-integration`)."
    ),
)

requires_postgres = pytest.mark.skipif(
    not POSTGRES_DSN,
    reason=(
        "Set POSTGRES_DSN to a running Postgres instance to run this test "
        "(see `make test-integration`)."
    ),
)


@pytest.fixture
def fga_api_url() -> str:
    assert FGA_API_URL is not None  # guaranteed by `requires_openfga`
    return FGA_API_URL


@pytest.fixture
async def live_client(fga_api_url):
    """
    A real `OpenFGAClient`, pointed at a fresh store created just for this
    test, and deleted after it.
    """
    client = OpenFGAClient(api_url=fga_api_url, store_id=None, model_id=None)
    try:
        client.store_id = await client.create_store(name="py-authz-live-test")
        yield client
        await client.delete_store(client.store_id)
    finally:
        await client.aclose()


@pytest.fixture(scope="session")
def postgres_dsn():
    """
    A database created for this run and dropped after it. `postgres_schema`
    truncates every table, and `POSTGRES_DSN` is normally the developer's
    own control-plane database.
    """
    import asyncpg

    assert POSTGRES_DSN is not None  # guaranteed by `requires_postgres`
    name = f"py_authz_live_{uuid.uuid4().hex[:12]}"

    async def execute(statement: str) -> None:
        conn = await asyncpg.connect(POSTGRES_DSN)
        try:
            await conn.execute(statement)
        finally:
            await conn.close()

    asyncio.run(execute(f'CREATE DATABASE "{name}"'))
    try:
        yield urlunsplit(urlsplit(POSTGRES_DSN)._replace(path=f"/{name}"))
    finally:
        asyncio.run(execute(f'DROP DATABASE "{name}" WITH (FORCE)'))


async def _delete_tenant_stores(conn) -> None:
    """Stores of tenants a test created through the API and left behind."""
    if not FGA_API_URL:
        return
    client = OpenFGAClient.for_tenant(api_url=FGA_API_URL)
    try:
        for row in await conn.fetch("SELECT store_id FROM tenants"):
            # Storage tests record made-up ids, which OpenFGA rejects.
            with contextlib.suppress(InvalidAuthzRequest):
                await client.delete_store(row["store_id"])
    finally:
        await client.aclose()


@pytest.fixture
async def postgres_schema(postgres_dsn):
    """
    Applies the bundled schema (`py_authz.storage.schema.apply_schema`)
    against this run's database, then truncates every table it owns after
    the test so tests stay independent.
    """
    import asyncpg

    from py_authz.storage.schema import apply_schema

    await apply_schema(postgres_dsn)
    try:
        yield
    finally:
        conn = await asyncpg.connect(postgres_dsn)
        try:
            await _delete_tenant_stores(conn)
            await conn.execute(
                "TRUNCATE tenants, tenant_models, audit_logs, operators, "
                "service_accounts, model_versions, control_plane_jobs"
            )
        finally:
            await conn.close()
