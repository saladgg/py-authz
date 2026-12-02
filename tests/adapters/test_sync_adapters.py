"""DX3-18: Django, DRF, Flask and ASGI adapters share one decision table."""

import json

import django
import pytest
from django.conf import settings

if not settings.configured:
    settings.configure(
        SECRET_KEY="test",  # noqa: S106 — test-only settings
        ALLOWED_HOSTS=["*"],
        INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.auth", "rest_framework"],
        DATABASES={},
        REST_FRAMEWORK={"DEFAULT_AUTHENTICATION_CLASSES": [], "UNAUTHENTICATED_USER": None},
    )
    django.setup()

from django.test import RequestFactory  # noqa: E402
from flask import Flask, g  # noqa: E402
from rest_framework.response import Response  # noqa: E402
from rest_framework.test import APIRequestFactory  # noqa: E402
from rest_framework.views import APIView  # noqa: E402

from py_authz import Identity, SyncAuthz  # noqa: E402
from py_authz.adapters.asgi import AuthzMiddleware  # noqa: E402
from py_authz.adapters.django import require_django  # noqa: E402
from py_authz.adapters.drf import (  # noqa: E402
    AuthzMisconfigured,
    AuthzUnavailable,
    authz_permission,
)
from py_authz.adapters.flask import flask_check, require_flask  # noqa: E402
from py_authz.core.exceptions import ExternalServiceError, UpstreamRequestRejected  # noqa: E402
from py_authz.core.types import Resource  # noqa: E402
from py_authz.modeling.base import Relation, ResourceModel  # noqa: E402
from py_authz.modeling.registry import ResourceModelRegistry  # noqa: E402
from py_authz.testkit import make_fake_authz  # noqa: E402

ALICE = Identity(id="user:alice")


class AdapterDoc(ResourceModel):
    type = "dx318_doc"
    viewer = Relation("viewer")


class StubAuthz:
    """A `SyncAuthz`-shaped stub: `can` returns `outcome` or raises it."""

    def __init__(self, outcome):
        self.outcome = outcome
        self.calls = []

    def can(self, relation, user, resource):
        self.calls.append((relation, user, resource))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


class AsyncStubAuthz(StubAuthz):
    async def can(self, relation, user, resource):  # type: ignore[override]
        return super().can(relation, user, resource)


OUTCOMES = [
    (True, False, 200),
    (False, False, 403),
    (ExternalServiceError("down"), False, 503),
    (ExternalServiceError("down"), True, 200),
    (TimeoutError(), False, 503),
    (UpstreamRequestRejected("bad", status_code=400), True, 500),
]


# ----------------------------------------------------------------------
# Django
# ----------------------------------------------------------------------


class _User:
    def __init__(self, pk, authenticated=True):
        self.pk = pk
        self.is_authenticated = authenticated


def _django_view(authz, **kwargs):
    @require_django(
        authz,
        AdapterDoc.viewer,
        resource_getter=lambda request, doc_id: AdapterDoc(id=doc_id),
        **kwargs,
    )
    def view(request, doc_id):
        from django.http import HttpResponse

        return HttpResponse(f"doc {doc_id}")

    return view


@pytest.mark.parametrize("outcome, fail_open, status", OUTCOMES)
def test_django_decision_table(outcome, fail_open, status):
    request = RequestFactory().get("/")
    request.identity = ALICE
    response = _django_view(StubAuthz(outcome), fail_open=fail_open)(request, doc_id="1")
    assert response.status_code == status
    if status != 200:
        assert "detail" in json.loads(response.content)


def test_django_identity_sources():
    stub = StubAuthz(True)
    view = _django_view(stub)
    factory = RequestFactory()

    request = factory.get("/")
    request.user = _User(7)
    assert view(request, doc_id="1").status_code == 200
    assert stub.calls[-1][1] == Identity(id="user:7")

    request = factory.get("/")
    request.user = _User(None, authenticated=False)
    assert view(request, doc_id="1").status_code == 401
    assert view(factory.get("/"), doc_id="1").status_code == 401


def test_django_per_request_authz_and_real_sync_authz():
    registry = ResourceModelRegistry()
    registry.register(AdapterDoc)
    fake = make_fake_authz(model_registry=registry)
    with SyncAuthz(fake) as sync:
        sync.grant(ALICE, "viewer", AdapterDoc(id="1"))
        view = _django_view(lambda request: sync)
        request = RequestFactory().get("/")
        request.identity = ALICE
        assert view(request, doc_id="1").content == b"doc 1"
        assert view(request, doc_id="2").status_code == 403


# ----------------------------------------------------------------------
# DRF
# ----------------------------------------------------------------------


def _drf_request(identity=ALICE):
    request = RequestFactory().get("/")
    if identity is not None:
        request.identity = identity
    return request


def test_drf_object_permission():
    stub = StubAuthz(True)
    perm = authz_permission(stub, AdapterDoc.viewer)()
    assert perm.__class__.__name__ == "AuthzPermission_viewer"
    assert perm.has_permission(_drf_request(), None) is True  # no view resource: defer
    assert perm.has_object_permission(_drf_request(), None, AdapterDoc(id="1")) is True
    assert perm.has_object_permission(_drf_request(), None, Resource("dx318_doc", "2"))
    assert (
        perm.has_object_permission(_drf_request(identity=None), None, AdapterDoc(id="1")) is False
    )
    with pytest.raises(TypeError, match="resource_getter"):
        perm.has_object_permission(_drf_request(), None, {"id": 1})

    mapped = authz_permission(stub, "viewer", resource_getter=lambda o: AdapterDoc(id=o["id"]))()
    assert mapped.has_object_permission(_drf_request(), None, {"id": 3})
    assert stub.calls[-1][2].id == 3


def test_drf_view_permission_and_errors():
    perm = authz_permission(
        StubAuthz(False),
        AdapterDoc.viewer,
        view_resource_getter=lambda request, view: AdapterDoc(id="parent"),
    )()
    assert perm.has_permission(_drf_request(), None) is False

    with pytest.raises(AuthzUnavailable):
        authz_permission(StubAuthz(ExternalServiceError("x")), "viewer")().has_object_permission(
            _drf_request(), None, AdapterDoc(id="1")
        )
    with pytest.raises(AuthzMisconfigured):
        authz_permission(
            StubAuthz(UpstreamRequestRejected("x", status_code=400)), "viewer", fail_open=True
        )().has_object_permission(_drf_request(), None, AdapterDoc(id="1"))
    assert authz_permission(
        StubAuthz(ExternalServiceError("x")), "viewer", fail_open=True
    )().has_object_permission(_drf_request(), None, AdapterDoc(id="1"))


@pytest.mark.parametrize(
    "outcome, status", [(True, 200), (False, 403), (ExternalServiceError("x"), 503)]
)
def test_drf_api_view_end_to_end(outcome, status):
    class DocView(APIView):
        permission_classes = [
            authz_permission(
                StubAuthz(outcome),
                AdapterDoc.viewer,
                view_resource_getter=lambda request, view: AdapterDoc(id="1"),
            )
        ]

        def get(self, request):
            return Response({"ok": True})

    request = APIRequestFactory().get("/")
    request.identity = ALICE
    assert DocView.as_view()(request).status_code == status


# ----------------------------------------------------------------------
# Flask
# ----------------------------------------------------------------------


def _flask_app(authz, **kwargs):
    app = Flask(__name__)

    @app.before_request
    def identify():
        from flask import request

        if "X-User" in request.headers:
            g.identity = Identity(id=request.headers["X-User"])

    @app.get("/docs/<doc_id>")
    @require_flask(
        authz,
        AdapterDoc.viewer,
        resource_getter=lambda request, doc_id: AdapterDoc(id=doc_id),
        **kwargs,
    )
    def doc(doc_id):
        return {"id": doc_id}

    @app.get("/guarded")
    def guarded():
        flask_check(authz, "viewer", AdapterDoc(id="g"), user=ALICE, **kwargs)
        return {"ok": True}

    return app


@pytest.mark.parametrize("outcome, fail_open, status", OUTCOMES)
def test_flask_decision_table(outcome, fail_open, status):
    client = _flask_app(StubAuthz(outcome), fail_open=fail_open).test_client()
    response = client.get("/docs/1", headers={"X-User": "user:alice"})
    assert response.status_code == status
    if status != 200:
        assert "detail" in response.get_json()
    assert client.get("/guarded").status_code == status


def test_flask_requires_an_identity_and_passes_view_args():
    stub = StubAuthz(True)
    client = _flask_app(lambda request: stub).test_client()
    assert client.get("/docs/1").status_code == 401
    assert client.get("/docs/9", headers={"X-User": "user:bob"}).get_json() == {"id": "9"}
    relation, user, resource = stub.calls[-1]
    assert (relation, user, resource.id) == (AdapterDoc.viewer, Identity(id="user:bob"), "9")


# ----------------------------------------------------------------------
# ASGI
# ----------------------------------------------------------------------


async def _downstream(scope, receive, send):
    await send({"type": "http.response.start", "status": 204, "headers": []})
    await send({"type": "http.response.body", "body": b""})


async def _call(middleware, scope):
    sent = []

    async def receive():  # pragma: no cover — never read
        return {}

    async def send(message):
        sent.append(message)

    await middleware(scope, receive, send)
    return sent


def _http(identity=ALICE, path="/docs/1"):
    scope = {"type": "http", "path": path, "state": {}}
    if identity is not None:
        scope["state"]["identity"] = identity
    return scope


def _doc_rule(scope):
    if scope["path"].startswith("/docs/"):
        return AdapterDoc.viewer, AdapterDoc(id=scope["path"].rsplit("/", 1)[-1])
    return None


@pytest.mark.parametrize("outcome, fail_open, status", OUTCOMES)
async def test_asgi_decision_table(outcome, fail_open, status):
    middleware = AuthzMiddleware(
        _downstream, AsyncStubAuthz(outcome), _doc_rule, fail_open=fail_open
    )
    sent = await _call(middleware, _http())
    assert sent[0]["status"] == (204 if status == 200 else status)
    if status != 200:
        assert "detail" in json.loads(sent[1]["body"])


async def test_asgi_passthrough_identity_and_resolvers():
    stub = AsyncStubAuthz(True)

    async def async_rule(scope):
        return _doc_rule(scope)

    async def async_resolver(scope):
        return stub

    passthrough = await _call(AuthzMiddleware(_downstream, stub, _doc_rule), {"type": "lifespan"})
    assert passthrough[0]["status"] == 204
    unguarded = await _call(AuthzMiddleware(_downstream, stub, _doc_rule), _http(path="/health"))
    assert unguarded[0]["status"] == 204
    assert stub.calls == []

    no_user = await _call(AuthzMiddleware(_downstream, stub, async_rule), _http(identity=None))
    assert no_user[0]["status"] == 401
    assert (await _call(AuthzMiddleware(_downstream, async_resolver, async_rule), _http()))[0][
        "status"
    ] == 204
    assert (await _call(AuthzMiddleware(_downstream, lambda s: stub, _doc_rule), _http()))[0][
        "status"
    ] == 204
    assert stub.calls[-1][2].id == "1"


async def test_asgi_closes_a_denied_websocket():
    scope = {"type": "websocket", "path": "/docs/1", "state": {"identity": ALICE}}
    sent = await _call(AuthzMiddleware(_downstream, AsyncStubAuthz(False), _doc_rule), scope)
    assert sent == [{"type": "websocket.close", "code": 1008}]
