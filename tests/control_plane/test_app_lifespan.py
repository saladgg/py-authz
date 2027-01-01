"""
DX3-4: unit coverage for `control_plane/app.py`'s lifespan wiring.

The live suite (`tests/live/test_control_plane_live.py`) runs `_wire`
against real services; this covers the same code in the default offline
run by patching the store/client classes `app.py` constructs, so
construction order, cleanup registration and the Redis/no-Redis branches
are checked on every `make test`.
"""

import pytest
from starlette.testclient import TestClient

from py_authz.audit.batching import BatchingAuditLogger
from py_authz.control_plane import app as app_module
from py_authz.control_plane.rate_limit import (
    FallbackRateLimiter,
    InMemoryRateLimiter,
    RedisRateLimiter,
)
from py_authz.control_plane.settings import ControlPlaneSettings
from py_authz.control_plane.throttle import FallbackCounter, InMemoryCounter, RequestLimits
from py_authz.core.exceptions import ConfigurationError
from py_authz.core.locks import InProcessLockManager, RedisLockManager


class _Events(list):
    pass


@pytest.fixture
def events():
    return _Events()


@pytest.fixture
def patched(monkeypatch, events):
    """Replace every I/O-owning class `_wire` builds with a recorder."""

    def store_class(name, *, interrupted=0):
        class FakeStore:
            def __init__(self, dsn, **pool):
                self.dsn = dsn
                self.pool = pool

            async def connect(self):
                events.append(f"connect:{name}")

            async def close(self):
                events.append(f"close:{name}")

            async def ping(self):
                return None

            async def fail_interrupted(self):
                return interrupted

        FakeStore.__name__ = name
        return FakeStore

    for name in (
        "PostgresTenantStore",
        "PostgresModelRegistry",
        "PostgresAuditQuery",
        "ServiceAccountStore",
        "OperatorStore",
        "ModelVersionStore",
        "PostgresAuditLogger",
    ):
        monkeypatch.setattr(app_module, name, store_class(name))
    monkeypatch.setattr(app_module, "JobStore", store_class("JobStore", interrupted=2))

    class FakePool:
        def __init__(self, dsn, **settings):
            self.settings = settings

        async def close(self):
            events.append("close:pg_pool")

    class FakeAsyncpg:
        @staticmethod
        async def create_pool(dsn, **settings):
            events.append("create:pg_pool")
            return FakePool(dsn, **settings)

    monkeypatch.setattr(app_module, "asyncpg", FakeAsyncpg)

    async def fake_apply_schema(dsn):
        events.append("apply_schema")

    monkeypatch.setattr(app_module, "apply_schema", fake_apply_schema)

    async def fake_pending_migrations(dsn):
        events.append("pending_migrations")
        return ["0010_audit_logs_filter_indexes"]

    monkeypatch.setattr(app_module, "pending_migrations", fake_pending_migrations)

    class FakeModelLifecycle:
        def __init__(self, *, model_factory=None, model_registry=None, **kwargs):
            self.model = model_factory() if model_factory else None
            self.model_registry = model_registry
            self.kwargs = kwargs

        async def sync(self, client):
            events.append("rbac_sync")
            client.model_id = "rbac-model-1"

    monkeypatch.setattr(app_module, "ModelLifecycle", FakeModelLifecycle)

    class FakeRedis:
        async def aclose(self):
            events.append("close:redis")

        async def ping(self):
            return True

    monkeypatch.setattr(app_module, "redis_from_url", lambda url: FakeRedis())

    loaded = []
    monkeypatch.setattr(app_module, "load_module", loaded.append)
    return loaded


def _settings(**overrides):
    base = {
        "fga_api_url": "http://fga:8080",
        "rbac_fga_api_url": "http://fga:8080",
        "rbac_fga_store_id": "rbac-store",
        "postgres_dsn": "postgres://cp/cp",
        "oidc_issuer": "https://idp.example/realms/x",
        "oidc_audience": "cp",
    }
    base.update(overrides)
    return ControlPlaneSettings(**base)


def test_lifespan_wires_everything_and_tears_down_in_reverse(patched, events):
    settings = _settings(model_module="myapp.models", redis_url="redis://r:6379/0")
    app = app_module.create_app(settings)

    with TestClient(app) as client:
        state = app.state
        assert patched == ["myapp.models"]
        assert events[0] == "apply_schema"
        assert state.rbac_fga_client.model_id == "rbac-model-1"
        assert isinstance(state.service_account_rate_limiter, FallbackRateLimiter)
        assert isinstance(state.service_account_rate_limiter.primary, RedisRateLimiter)
        assert isinstance(state.request_throttle._counter, FallbackCounter)
        assert state.request_throttle.limits == RequestLimits(60, 1200, 60)
        assert state.multi_tenant_authz.invalidate_identity_on_write is True
        assert isinstance(state.tenant_manager.lock_manager, RedisLockManager)
        assert state.redis_cache is not None
        assert set(state.readiness_checks) == {"postgres", "openfga", "redis"}
        # REL3-14: one shared pool for every store and the audit writer.
        assert state._pg_pool.settings == {"min_size": 1, "max_size": 10, "command_timeout": 5.0}
        for name in app_module._STORE_STATE_NAMES:
            assert getattr(state, name).pool["pool"] is state._pg_pool
        # REL3-16: decisions are batched in front of the Postgres writer.
        assert isinstance(state._audit_logger, BatchingAuditLogger)
        # REL3-19: a short-TTL RBAC decision cache, invalidated per identity.
        rbac_engine = state.rbac_authz._engine
        assert rbac_engine.cache is not None
        assert rbac_engine.cache_ttl == 5
        assert rbac_engine.invalidate_identity_on_write is True
        assert state.operator_store.pool["login_interval"] == 300
        assert "pending_migrations" not in events
        assert client.get("/livez").status_code == 200

    connects = [e.split(":", 1)[1] for e in events if e.startswith("connect:")]
    assert events[-1] == "close:pg_pool"  # opened first, closed last
    closes = [
        e.split(":", 1)[1]
        for e in events
        if e.startswith("close:") and e not in ("close:redis", "close:pg_pool")
    ]
    assert closes == list(reversed(connects))
    # Redis closes before the stores opened ahead of it.
    assert events.index("close:redis") < events.index("close:PostgresAuditLogger")


def test_lifespan_without_redis_uses_in_process_fallbacks(patched, events, caplog):
    settings = _settings(
        apply_schema_on_startup=False,
        rbac_fga_api_url="http://rbac-fga:8080",
        rbac_cache_ttl=0,
    )
    app = app_module.create_app(settings)

    with TestClient(app):
        state = app.state
        assert "apply_schema" not in events
        # REL3-10: with DDL off, boot checks and warns about pending migrations.
        assert "pending_migrations" in events
        assert state.rbac_authz._engine.cache is None
        assert "py-authz db migrate" in caplog.text
        assert "0010_audit_logs_filter_indexes" in caplog.text
        assert patched == []
        assert isinstance(state.service_account_rate_limiter, InMemoryRateLimiter)
        assert isinstance(state.request_throttle._counter, InMemoryCounter)
        assert isinstance(state.tenant_manager.lock_manager, InProcessLockManager)
        assert state.redis_cache is None
        assert set(state.readiness_checks) == {"postgres", "openfga", "openfga_rbac"}


def test_startup_failure_still_closes_what_was_opened(patched, events, monkeypatch):
    class FailingLifecycle:
        def __init__(self, *, model_factory=None, model_registry=None, **kwargs):
            self.model_registry = model_registry

        async def sync(self, client):
            raise RuntimeError("rbac model rejected")

    monkeypatch.setattr(app_module, "ModelLifecycle", FailingLifecycle)
    app = app_module.create_app(_settings())

    with pytest.raises(RuntimeError, match="rbac model rejected"), TestClient(app):
        pass

    assert "close:PostgresTenantStore" in events
    assert "close:PostgresAuditLogger" in events


def test_prometheus_metrics_endpoint_off_by_default(patched, events):
    app = app_module.create_app(_settings())

    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 404


def test_prometheus_metrics_endpoint_serves_text_format(patched, events):
    """REL3-24."""
    from py_authz.core.prometheus import PrometheusMetrics

    app = app_module.create_app(_settings(prometheus_metrics=True))

    with TestClient(app) as client:
        assert isinstance(app.state.metrics, PrometheusMetrics)
        client.get("/livez")
        resp = client.get("/metrics")

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain")
    assert "py_authz_control_plane_requests_total" in resp.text
    assert "py_authz_control_plane_request_duration_ms_bucket" in resp.text


def test_prometheus_metrics_endpoint_checks_the_token(patched, events):
    app = app_module.create_app(_settings(prometheus_metrics=True, metrics_token="s3cret"))  # noqa: S106

    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 401
        bad = client.get("/metrics", headers={"Authorization": "Bearer nope"})
        good = client.get("/metrics", headers={"Authorization": "Bearer s3cret"})

    assert bad.status_code == 401
    assert bad.headers["www-authenticate"] == "Bearer"
    assert good.status_code == 200


def test_clean_boot_logs_no_schema_or_interrupted_job_warnings(
    patched, events, monkeypatch, caplog
):
    """With DDL off, an up-to-date schema and no orphaned jobs, boot is
    quiet — neither warning fires."""

    async def no_pending(dsn):
        events.append("pending_migrations")
        return []

    async def none_interrupted(self):
        return 0

    monkeypatch.setattr(app_module, "pending_migrations", no_pending)
    monkeypatch.setattr(app_module.JobStore, "fail_interrupted", none_interrupted)
    app = app_module.create_app(_settings(apply_schema_on_startup=False))

    with caplog.at_level("WARNING"), TestClient(app):
        assert "pending_migrations" in events
        assert app.state.job_runner is not None

    assert "pending migration" not in caplog.text
    assert "interrupted control-plane job" not in caplog.text


# ----------------------------------------------------------------------
# SEC3-5 / ARCH3-11: OpenFGA connections and credentials
# ----------------------------------------------------------------------


def test_one_shared_product_connection_backs_every_manager(patched, events):
    app = app_module.create_app(_settings(allow_shared_unauthenticated_fga=True))

    with TestClient(app):
        state = app.state
        connection = state.fga_connection
        assert state.tenant_manager.connection is connection
        assert state.migration_manager.connection is connection
        assert state.multi_tenant_authz.connection is connection
        assert state.tenant_manager.model_lifecycle is state.model_lifecycle
        assert state.migration_manager.model_lifecycle is state.model_lifecycle
        # Same URL, same (no) credentials: the RBAC store reuses it too.
        assert state.rbac_fga_client._client is connection.client()._client


def test_shared_unauthenticated_rbac_store_logs_a_security_warning(patched, events, caplog):
    app = app_module.create_app(_settings())

    with TestClient(app):
        pass

    assert any("SECURITY" in r.getMessage() for r in caplog.records)


def test_shared_unauthenticated_warning_can_be_silenced(patched, events, caplog):
    app = app_module.create_app(_settings(allow_shared_unauthenticated_fga=True))

    with TestClient(app):
        pass

    assert not any("SECURITY" in r.getMessage() for r in caplog.records)


def test_authenticated_product_connection_suppresses_the_warning(patched, events, caplog):
    from py_authz.clients.openfga_auth import OpenFGACredentials

    settings = _settings(fga_credentials=OpenFGACredentials(api_token="k"))  # noqa: S106
    app = app_module.create_app(settings)

    with TestClient(app):
        assert app.state.fga_connection.authenticated is True
        # Shares the server and (by default) the credentials.
        assert app.state.rbac_fga_client.authenticated is True

    assert not any("SECURITY" in r.getMessage() for r in caplog.records)


def test_rbac_store_with_its_own_credentials_gets_its_own_connection(patched, events):
    from py_authz.clients.openfga_auth import OpenFGACredentials

    settings = _settings(
        allow_shared_unauthenticated_fga=True,
        rbac_fga_credentials=OpenFGACredentials(api_token="rbac-key"),  # noqa: S106
    )
    app = app_module.create_app(settings)

    with TestClient(app):
        state = app.state
        assert state.fga_connection.authenticated is False
        assert state.rbac_fga_client.authenticated is True
        assert state.rbac_fga_client._client is not state.fga_connection.client()._client


def test_jobs_drain_before_any_connection_closes(patched, events, monkeypatch):
    """The OpenFGA and Redis connections used to close first, so a job
    still draining at shutdown failed, and couldn't undo its work."""
    aclose = app_module.JobRunner.aclose

    async def recorded(self):
        events.append("jobs_drained")
        await aclose(self)

    monkeypatch.setattr(app_module.JobRunner, "aclose", recorded)
    app = app_module.create_app(_settings(redis_url="redis://r:6379/0"))
    with TestClient(app):
        connection = app.state.fga_connection
        close = connection.aclose

        async def close_connection():
            events.append("close:openfga")
            await close()

        monkeypatch.setattr(connection, "aclose", close_connection)

    closes = [e for e in events if e.startswith("close:") or e == "jobs_drained"]
    assert closes[0] == "jobs_drained"


def test_keycloak_provisioning_is_optional(patched, events):
    app = app_module.create_app(_settings())
    with TestClient(app):
        assert app.state.onboarding_planner.keycloak is None

    app = app_module.create_app(
        _settings(
            keycloak_client_id="prov",
            keycloak_client_secret="s",  # noqa: S106 — test value
            keycloak_issuer="https://idp.example/realms/products",
            keycloak_send_invites=True,
        )
    )
    with TestClient(app):
        keycloak = app.state.onboarding_planner.keycloak
        assert keycloak.realm == "products"
        assert app.state.onboarding_provisioner.send_invites is True
    assert keycloak._client.is_closed


def test_half_configured_keycloak_fails_at_startup(patched, events):
    app = app_module.create_app(_settings(keycloak_client_id="prov"))
    with pytest.raises(ConfigurationError, match="KEYCLOAK_CLIENT_SECRET"), TestClient(app):
        pass
