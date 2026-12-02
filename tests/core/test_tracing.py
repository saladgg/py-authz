"""DX3-20: OpenTelemetry spans and trace-context propagation."""

import builtins
import importlib
import sys
import types

import httpx
import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, StatusCode

from py_authz.cache.memory import InMemoryCache
from py_authz.clients.openfga import OpenFGAClient
from py_authz.core import tracing
from py_authz.core.enforcement import AuthzEngine
from py_authz.core.exceptions import AuthorizationDenied, ServiceUnavailable
from py_authz.core.types import AuthzRequest, Identity, Resource

_EXPORTER = InMemorySpanExporter()
_PROVIDER = TracerProvider()
_PROVIDER.add_span_processor(SimpleSpanProcessor(_EXPORTER))


@pytest.fixture
def spans(monkeypatch):
    # The global provider can be set only once per process; route this
    # module's tracer lookups to a private one instead.
    monkeypatch.setattr(
        tracing.trace, "get_tracer", lambda name, *a, **k: _PROVIDER.get_tracer(name)
    )
    _EXPORTER.clear()
    yield _EXPORTER
    _EXPORTER.clear()


def _by_name(exporter, name):
    return [s for s in exporter.get_finished_spans() if s.name == name]


def _client(status=200, body=None):
    seen: list[httpx.Request] = []

    def handler(request):
        seen.append(request)
        return httpx.Response(status, json=body if body is not None else {"allowed": True})

    http = httpx.AsyncClient(base_url="http://fga:8080", transport=httpx.MockTransport(handler))
    client = OpenFGAClient("http://fga:8080", "store-1", "m1", http_client=http, max_retries=0)
    return client, seen


REQUEST = AuthzRequest(
    identity=Identity(id="user:alice"), action="viewer", resource=Resource("doc", "secret")
)


@pytest.mark.asyncio
async def test_enforce_emits_nested_spans_and_propagates_traceparent(spans):
    client, seen = _client()
    engine = AuthzEngine(fga_client=client, cache=InMemoryCache(), tenant_id="acme")

    assert await engine.enforce(REQUEST) is True
    assert await engine.enforce(REQUEST) is True  # cache hit

    enforce = _by_name(spans, "py_authz.enforce")
    assert [s.attributes["py_authz.cache_hit"] for s in enforce] == [False, True]
    first = enforce[0]
    assert first.attributes["py_authz.relation"] == "viewer"
    assert first.attributes["py_authz.object_type"] == "doc"
    assert first.attributes["py_authz.tenant_id"] == "acme"
    assert first.attributes["py_authz.allowed"] is True
    # No identities or object ids in span attributes.
    flat = " ".join(str(v) for s in spans.get_finished_spans() for v in s.attributes.values())
    assert "alice" not in flat and "secret" not in flat

    (http_span,) = _by_name(spans, "OpenFGA POST /stores/{store_id}/check")
    assert http_span.kind is SpanKind.CLIENT
    assert http_span.parent.span_id == first.context.span_id
    assert http_span.attributes["openfga.store_id"] == "store-1"
    assert http_span.attributes["server.address"] == "fga"
    assert http_span.attributes["http.response.status_code"] == 200
    assert http_span.attributes["py_authz.retries"] == 0
    trace_id = format(http_span.context.trace_id, "032x")
    assert trace_id in seen[0].headers["traceparent"]
    assert {s.name for s in spans.get_finished_spans()} >= {
        "py_authz.cache.get",
        "py_authz.cache.set",
    }


@pytest.mark.asyncio
async def test_denial_is_not_an_error_but_a_failure_is(spans):
    client, _ = _client(body={"allowed": False})
    with pytest.raises(AuthorizationDenied):
        await AuthzEngine(fga_client=client, raise_on_denied=True).enforce(REQUEST)
    (denied,) = _by_name(spans, "py_authz.enforce")
    assert denied.status.status_code is StatusCode.UNSET

    spans.clear()

    def boom(request):
        raise httpx.ConnectError("refused", request=request)

    http = httpx.AsyncClient(base_url="http://fga", transport=httpx.MockTransport(boom))
    broken = OpenFGAClient("http://fga", "s", None, http_client=http, max_retries=0)
    with pytest.raises(ServiceUnavailable):
        await AuthzEngine(fga_client=broken).enforce(REQUEST)
    (failed,) = _by_name(spans, "py_authz.enforce")
    assert failed.status.status_code is StatusCode.ERROR
    assert failed.events[0].name == "exception"


@pytest.mark.asyncio
async def test_bulk_and_list_objects_spans(spans):
    client, _ = _client(body={"objects": ["doc:1", "doc:2"]})
    engine = AuthzEngine(fga_client=client)

    await engine.list_objects(Identity(id="user:a"), "viewer", "doc")

    (listed,) = _by_name(spans, "py_authz.list_objects")
    assert listed.attributes["py_authz.result_count"] == 2

    class NoBatch:
        store_id = "s"

        async def check(self, **kwargs):
            return True

    await AuthzEngine(fga_client=NoBatch()).bulk_enforce([REQUEST, REQUEST])
    (bulk,) = _by_name(spans, "py_authz.bulk_enforce")
    assert bulk.attributes["py_authz.batch_size"] == 2


def test_helpers_are_no_ops_without_opentelemetry(monkeypatch):
    real_import = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name.startswith("opentelemetry"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    try:
        module = importlib.reload(tracing)
        assert module.enabled() is False
        with module.start_span("x", attributes={"a": 1}) as span:
            span.set_attribute("b", 2)
            span.record_exception(ValueError())
            span.set_status("ignored")
        assert module.inject_trace_context({}) == {}
    finally:
        monkeypatch.setattr(builtins, "__import__", real_import)
        importlib.reload(tracing)
    assert tracing.enabled() is True


def test_control_plane_otel_switch(monkeypatch):
    from py_authz.control_plane import app as app_module
    from py_authz.control_plane.settings import ControlPlaneSettings
    from py_authz.core.exceptions import ConfigurationError

    settings = ControlPlaneSettings(
        fga_api_url="http://fga",
        rbac_fga_api_url="http://fga",
        rbac_fga_store_id="r",
        otel_instrument=True,
    )
    monkeypatch.setitem(sys.modules, "opentelemetry.instrumentation.fastapi", None)
    with pytest.raises(ConfigurationError, match="opentelemetry-instrumentation-fastapi"):
        app_module.create_app(settings)

    instrumented = []
    fake = types.ModuleType("opentelemetry.instrumentation.fastapi")
    fake.FastAPIInstrumentor = types.SimpleNamespace(
        instrument_app=lambda app, **kwargs: instrumented.append(kwargs)
    )
    monkeypatch.setitem(sys.modules, "opentelemetry.instrumentation.fastapi", fake)
    app_module.create_app(settings)
    assert instrumented == [{"excluded_urls": "livez,readyz,health,metrics"}]


def test_settings_read_the_otel_flag(monkeypatch):
    from py_authz.control_plane.settings import ControlPlaneSettings

    for name, value in {
        "FGA_API_URL": "http://fga",
        "CONTROL_PLANE_FGA_STORE_ID": "r",
        "CONTROL_PLANE_POSTGRES_DSN": "postgres://x",
        "CONTROL_PLANE_OIDC_ISSUER": "https://idp",
        "CONTROL_PLANE_OIDC_AUDIENCE": "cp",
        "CONTROL_PLANE_OTEL": "true",
    }.items():
        monkeypatch.setenv(name, value)
    assert ControlPlaneSettings.from_env().otel_instrument is True


def test_global_api_is_untouched():
    # The tests above never install a global provider.
    assert not isinstance(trace.get_tracer_provider(), TracerProvider)
