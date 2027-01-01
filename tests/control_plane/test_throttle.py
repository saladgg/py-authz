"""Request limits (`py_authz.control_plane.throttle`)."""

import pytest
from fastapi import Depends, FastAPI
from starlette.testclient import TestClient

from py_authz.control_plane.app import API_ROUTERS
from py_authz.control_plane.auth import _VERIFIED, authenticated
from py_authz.control_plane.errors import authz_error_handler
from py_authz.control_plane.rate_limit import InMemoryRateLimiter
from py_authz.control_plane.scopes import ANY_PRINCIPAL
from py_authz.control_plane.security import generate_secret, hash_secret
from py_authz.control_plane.service_accounts import ServiceAccount
from py_authz.control_plane.settings import ControlPlaneSettings
from py_authz.control_plane.throttle import (
    FallbackCounter,
    InMemoryCounter,
    RedisCounter,
    RequestLimits,
    RequestThrottle,
    expensive,
    is_expensive,
)
from py_authz.core.exceptions import AuthzError
from tests.control_plane.conftest import FakeBootstrapper, FakeOIDCValidator, bearer
from tests.fake_redis import FakeRedis


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


@pytest.mark.asyncio
async def test_in_memory_counter_counts_per_key_and_window():
    clock = Clock()
    counter = InMemoryCounter(clock=clock)
    assert await counter.peek("a") == (0, 60)
    assert await counter.hit("a") == (1, 60)
    clock.now = 20
    assert await counter.hit("a") == (2, 40)
    assert await counter.hit("b") == (1, 60)
    assert await counter.peek("a") == (2, 40)
    clock.now = 60
    assert await counter.peek("a") == (0, 60)
    assert await counter.hit("a") == (1, 60)


@pytest.mark.asyncio
async def test_in_memory_counter_is_bounded(monkeypatch):
    monkeypatch.setattr(InMemoryCounter, "MAX_KEYS", 2)
    counter = InMemoryCounter()
    for key in "abc":
        await counter.hit(key)
    assert list(counter._windows) == ["b", "c"]


@pytest.mark.asyncio
async def test_redis_counter_and_its_fallback():
    redis = FakeRedis()
    counter = FallbackCounter(RedisCounter(redis), InMemoryCounter())
    assert await counter.peek("a") == (0, 60)
    assert await counter.hit("a") == (1, 60)
    assert await counter.hit("a") == (2, 60)
    assert await counter.peek("a") == (2, 60)

    async def down(*_):
        raise ConnectionError

    redis.eval = redis.get = down
    assert await counter.hit("a") == (1, 60)
    assert await counter.peek("a") == (1, 60)


class Accounts:
    def __init__(self):
        self.secret = generate_secret("sa_ci")
        self.record = ServiceAccount(
            id="sa_ci",
            name="ci",
            description=None,
            secret_hash=hash_secret(self.secret),
            scopes=[],
            created_by="user:alice",
            created_at=None,
            last_used_at=None,
            revoked_at=None,
        )
        self.lookups = 0

    async def get(self, account_id):
        self.lookups += 1
        return self.record if account_id == "sa_ci" else None

    async def touch_last_used(self, account_id):
        pass


@pytest.fixture
def make_client():
    _VERIFIED.clear()

    def make(**limits):
        app = FastAPI()
        app.add_exception_handler(AuthzError, authz_error_handler)
        app.state.oidc_validator = FakeOIDCValidator(
            {"good-token": {"sub": "alice"}, "bobs-token": {"sub": "bob"}}
        )
        app.state.bootstrapper = FakeBootstrapper()
        app.state.service_account_store = Accounts()
        app.state.service_account_rate_limiter = InMemoryRateLimiter()
        app.state.request_throttle = RequestThrottle(InMemoryCounter(), RequestLimits(**limits))
        signed_in = Depends(authenticated(scope=ANY_PRINCIPAL))

        @app.get("/light", dependencies=[signed_in])
        async def light():
            return {}

        @app.get("/heavy", dependencies=[signed_in])
        @expensive
        async def heavy():
            return {}

        return TestClient(app)

    return make


def statuses(client, path, token, times):
    return [client.get(path, headers=bearer(token)).status_code for _ in range(times)]


def test_unknown_accounts_stop_reaching_the_database(make_client):
    client = make_client(failed_sign_ins=3)
    accounts = client.app.state.service_account_store
    assert statuses(client, "/light", accounts.secret, 1) == [200]
    accounts.lookups = 0

    assert statuses(client, "/light", "pasa_sa_nobody.x", 6) == [401] * 3 + [429] * 3
    assert accounts.lookups == 3
    # Nobody whose credentials work is affected.
    assert statuses(client, "/light", accounts.secret, 1) == [200]
    assert statuses(client, "/light", "good-token", 1) == [200]
    # An expired token is still a 401, which sends panel users to sign in.
    assert statuses(client, "/light", "expired", 1) == [401]


def test_a_rotated_secret_is_refused_even_if_recently_accepted(make_client):
    client = make_client()
    accounts = client.app.state.service_account_store
    assert statuses(client, "/light", accounts.secret, 1) == [200]
    old, accounts.secret = accounts.secret, generate_secret("sa_ci")
    accounts.record = ServiceAccount(
        **{**vars(accounts.record), "secret_hash": hash_secret(accounts.secret)}
    )
    assert statuses(client, "/light", old, 1) == [401]
    assert statuses(client, "/light", accounts.secret, 1) == [200]


def test_requests_are_limited_per_principal(make_client):
    client = make_client(requests=2)
    assert statuses(client, "/light", "good-token", 3) == [200, 200, 429]
    assert statuses(client, "/light", "bobs-token", 1) == [200]
    response = client.get("/light", headers=bearer())
    assert 0 < int(response.headers["Retry-After"]) <= 60
    assert response.json()["detail"].startswith("Too many requests. Try again in ")


def test_expensive_routes_have_their_own_limit(make_client):
    client = make_client(expensive=1)
    assert statuses(client, "/heavy", "good-token", 2) == [200, 429]
    assert statuses(client, "/light", "good-token", 1) == [200]


def test_zero_turns_limits_off(make_client):
    client = make_client(failed_sign_ins=0, requests=0, expensive=0)
    assert statuses(client, "/heavy", "good-token", 3) == [200] * 3
    assert statuses(client, "/light", "pasa_sa_nobody.x", 3) == [401] * 3


def test_routes_that_start_heavy_work_are_marked():
    marked = {
        route.name
        for router in API_ROUTERS
        for route in router.routes
        if is_expensive(route.endpoint)
    }
    assert marked == {
        "sync_model",
        "rollback_model",
        "start_migration",
        "preview",
        "apply",
        "create_tenant",
        "provision_tenant",
        "deprovision_tenant",
        "cache_stats",
        "invalidate_cache",
    }


def test_limits_come_from_the_environment(monkeypatch):
    for name, value in {
        "FGA_API_URL": "http://fga",
        "CONTROL_PLANE_FGA_STORE_ID": "s",
        "CONTROL_PLANE_POSTGRES_DSN": "postgres://x",
        "CONTROL_PLANE_OIDC_ISSUER": "http://idp",
        "CONTROL_PLANE_OIDC_AUDIENCE": "a",
        "CONTROL_PLANE_FAILED_SIGN_INS_PER_MINUTE": "1",
        "CONTROL_PLANE_REQUESTS_PER_MINUTE": "2",
        "CONTROL_PLANE_EXPENSIVE_REQUESTS_PER_MINUTE": "0",
    }.items():
        monkeypatch.setenv(name, value)
    settings = ControlPlaneSettings.from_env()
    assert settings.failed_sign_ins_per_minute == 1
    assert settings.requests_per_minute == 2
    assert settings.expensive_requests_per_minute == 0
