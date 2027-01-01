"""Oversized bodies are refused before parsing and authentication."""

import pytest
from fastapi import Body, FastAPI, WebSocket
from starlette.testclient import TestClient

from py_authz.control_plane.app import create_app
from py_authz.control_plane.body_limit import BodyLimitMiddleware
from py_authz.control_plane.settings import ControlPlaneSettings

JSON = {"content-type": "application/json"}


@pytest.fixture
def client():
    app = FastAPI()
    app.add_middleware(BodyLimitMiddleware, max_bytes=20)

    @app.post("/echo")
    async def echo(body: dict = Body()):
        return body

    @app.websocket("/ws")
    async def ws(socket: WebSocket):
        await socket.accept()
        await socket.send_text("ok")
        await socket.close()

    return TestClient(app)


def test_a_body_at_the_limit_is_accepted(client):
    body = b'{"a": "0123456789a"}'
    assert len(body) == 20
    assert client.post("/echo", content=body, headers=JSON).json() == {"a": "0123456789a"}


def test_a_declared_length_over_the_limit_is_refused(client):
    response = client.post("/echo", content=b'{"a": "0123456789ab"}', headers=JSON)
    assert response.status_code == 413
    assert response.json() == {"detail": "Request body is larger than 20 bytes"}


def test_a_chunked_body_over_the_limit_is_refused(client):
    chunks = (b" " * 10 for _ in range(3))
    response = client.post("/echo", content=chunks, headers=JSON)
    assert "content-length" not in response.request.headers
    assert response.status_code == 413


def test_websockets_pass_through(client):
    with client.websocket_connect("/ws") as socket:
        assert socket.receive_text() == "ok"


def test_the_control_plane_refuses_before_authentication_and_logs_it():
    app = create_app(
        ControlPlaneSettings(
            fga_api_url="http://fga",
            rbac_fga_api_url="http://fga",
            rbac_fga_store_id="s",
            max_body_bytes=100,
        )
    )
    # No lifespan: nothing behind authentication exists.
    response = TestClient(app).post("/api/v1/onboarding/preview", json={"template": "x" * 200})
    assert response.status_code == 413
    assert response.headers["X-Request-ID"]


def test_limit_is_configurable_from_the_environment(monkeypatch):
    monkeypatch.setenv("FGA_API_URL", "http://fga")
    monkeypatch.setenv("CONTROL_PLANE_FGA_STORE_ID", "s")
    monkeypatch.setenv("CONTROL_PLANE_POSTGRES_DSN", "postgres://x")
    monkeypatch.setenv("CONTROL_PLANE_OIDC_ISSUER", "http://idp")
    monkeypatch.setenv("CONTROL_PLANE_OIDC_AUDIENCE", "a")
    assert ControlPlaneSettings.from_env().max_body_bytes == 2 * 1024 * 1024
    monkeypatch.setenv("CONTROL_PLANE_MAX_BODY_BYTES", "1000")
    assert ControlPlaneSettings.from_env().max_body_bytes == 1000
