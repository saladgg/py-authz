"""SEC3-5: OpenFGA authentication (preshared key, OIDC client credentials).

Every credential below is a dummy value for a mock transport.
"""
# ruff: noqa: S106

import asyncio

import httpx
import pytest

from py_authz.clients.openfga import OpenFGAClient, OpenFGAConnection
from py_authz.clients.openfga_auth import (
    ClientCredentialsAuth,
    OpenFGACredentials,
    PresharedKeyAuth,
)
from py_authz.core.exceptions import ConfigurationError, ExternalServiceError


def _recording_transport(seen: list[httpx.Request], status=200, body=None):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, json=body if body is not None else {"allowed": True})

    return httpx.MockTransport(handler)


class TokenEndpoint:
    """A fake IdP token endpoint issuing tok-1, tok-2, ..."""

    def __init__(self, *, expires_in=300, status=200, body=None):
        self.requests: list[httpx.Request] = []
        self.expires_in = expires_in
        self.status = status
        self.body = body

    def client(self) -> httpx.AsyncClient:
        def handler(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            if self.body is not None:
                return httpx.Response(self.status, json=self.body)
            body = {"access_token": f"tok-{len(self.requests)}"}
            if self.expires_in is not None:
                body["expires_in"] = self.expires_in
            return httpx.Response(self.status, json=body)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _cc_auth(endpoint: TokenEndpoint, **kwargs) -> ClientCredentialsAuth:
    return ClientCredentialsAuth(
        token_url="https://idp/token",
        client_id="py-authz",
        client_secret="s3cret",
        http_client=endpoint.client(),
        **kwargs,
    )


# ----------------------------------------------------------------------
# Preshared key
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_api_token_sends_a_bearer_header_on_every_request():
    seen: list[httpx.Request] = []
    transport = _recording_transport(seen)
    client = OpenFGAClient("http://fga", "store", None, api_token="psk")
    client._client._transport = transport

    await client.check("user:1", "viewer", "doc:1")

    assert seen[0].headers["Authorization"] == "Bearer psk"
    assert client.authenticated is True
    await client.aclose()


def test_preshared_key_auth_rejects_an_empty_key_and_hides_it():
    with pytest.raises(ConfigurationError):
        PresharedKeyAuth("")
    assert "psk" not in repr(PresharedKeyAuth("psk"))


def test_api_token_and_auth_are_mutually_exclusive():
    with pytest.raises(ConfigurationError, match="not both"):
        OpenFGAClient("http://fga", None, None, api_token="a", auth=PresharedKeyAuth("b"))


# ----------------------------------------------------------------------
# Client credentials
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_client_credentials_fetches_once_and_reuses_the_token():
    endpoint = TokenEndpoint()
    auth = _cc_auth(endpoint, audience="openfga", scope="read write")
    seen: list[httpx.Request] = []
    http = httpx.AsyncClient(base_url="http://fga", transport=_recording_transport(seen), auth=auth)

    await http.post("/stores/s/check")
    await http.post("/stores/s/check")

    assert len(endpoint.requests) == 1
    form = endpoint.requests[0].content.decode()
    assert "grant_type=client_credentials" in form
    assert "audience=openfga" in form
    assert "scope=read+write" in form
    assert [r.headers["Authorization"] for r in seen] == ["Bearer tok-1", "Bearer tok-1"]
    await http.aclose()
    await auth.aclose()


@pytest.mark.asyncio
async def test_client_credentials_refreshes_an_expired_token(monkeypatch):
    import py_authz.clients.openfga_auth as auth_module

    now = [1000.0]
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now[0])
    endpoint = TokenEndpoint(expires_in=60)
    auth = _cc_auth(endpoint)
    seen: list[httpx.Request] = []
    http = httpx.AsyncClient(base_url="http://fga", transport=_recording_transport(seen), auth=auth)

    await http.get("/x")
    now[0] += 29  # within lifetime minus the 30 s leeway
    await http.get("/x")
    now[0] += 2
    await http.get("/x")

    assert [r.headers["Authorization"] for r in seen] == [
        "Bearer tok-1",
        "Bearer tok-1",
        "Bearer tok-2",
    ]
    await http.aclose()


@pytest.mark.asyncio
async def test_client_credentials_retries_once_with_a_fresh_token_on_401():
    endpoint = TokenEndpoint(expires_in=None)  # default lifetime
    auth = _cc_auth(endpoint)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["Authorization"])
        ok = request.headers["Authorization"] == "Bearer tok-2"
        return httpx.Response(200 if ok else 401, json={})

    transport = httpx.MockTransport(handler)
    http = httpx.AsyncClient(base_url="http://fga", transport=transport, auth=auth)

    response = await http.get("/x")

    assert response.status_code == 200
    assert seen == ["Bearer tok-1", "Bearer tok-2"]
    await http.aclose()


@pytest.mark.asyncio
async def test_concurrent_requests_share_one_token_fetch():
    endpoint = TokenEndpoint()
    auth = _cc_auth(endpoint)
    http = httpx.AsyncClient(base_url="http://fga", transport=_recording_transport([]), auth=auth)

    await asyncio.gather(*(http.get("/x") for _ in range(10)))

    assert len(endpoint.requests) == 1
    await http.aclose()


@pytest.mark.asyncio
async def test_a_401_after_another_task_refreshed_reuses_the_new_token():
    endpoint = TokenEndpoint()
    auth = _cc_auth(endpoint)
    first = await auth._get_token()
    await auth._get_token(stale=first)  # someone saw tok-1 rejected: refresh

    assert await auth._get_token(stale=first) == "tok-2"  # no third fetch
    assert len(endpoint.requests) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "endpoint",
    [TokenEndpoint(status=401, body={"error": "invalid_client"}), TokenEndpoint(body={})],
)
async def test_token_failures_raise_without_leaking_the_secret(endpoint):
    auth = _cc_auth(endpoint)

    with pytest.raises(ExternalServiceError) as excinfo:
        await auth._get_token()

    assert "s3cret" not in str(excinfo.value)
    assert "s3cret" not in repr(auth)


def test_client_credentials_requires_all_three_settings():
    with pytest.raises(ConfigurationError):
        ClientCredentialsAuth(token_url="", client_id="a", client_secret="b")


def test_client_credentials_is_async_only():
    auth = ClientCredentialsAuth(token_url="https://idp/t", client_id="a", client_secret="b")
    with (
        httpx.Client(auth=auth, transport=_recording_transport([])) as http,
        pytest.raises(RuntimeError, match="async"),
    ):
        http.get("http://fga/x")


@pytest.mark.asyncio
async def test_aclose_closes_only_a_token_client_it_created():
    own = ClientCredentialsAuth(token_url="https://idp/t", client_id="a", client_secret="b")
    await own.aclose()
    assert own._http.is_closed

    injected = TokenEndpoint().client()
    borrowed = ClientCredentialsAuth(
        token_url="https://idp/t",
        client_id="a",
        client_secret="b",
        http_client=injected,
    )
    await borrowed.aclose()
    assert not injected.is_closed
    await injected.aclose()


@pytest.mark.asyncio
async def test_closing_an_owning_client_closes_its_auth_too():
    auth = ClientCredentialsAuth(token_url="https://idp/t", client_id="a", client_secret="b")
    client = OpenFGAClient("http://fga", None, None, auth=auth)

    await client.aclose()

    assert auth._http.is_closed


# ----------------------------------------------------------------------
# OpenFGACredentials (configuration)
# ----------------------------------------------------------------------


def test_credentials_build_the_matching_auth():
    assert OpenFGACredentials().build_auth() is None
    assert OpenFGACredentials().configured is False
    assert isinstance(OpenFGACredentials(api_token="k").build_auth(), PresharedKeyAuth)
    cc = OpenFGACredentials(
        client_id="a",
        client_secret="b",
        token_url="https://idp/t",
        audience="aud",
        scope="s",
    ).build_auth()
    assert isinstance(cc, ClientCredentialsAuth)
    assert (cc.audience, cc.scope) == ("aud", "s")


@pytest.mark.parametrize(
    "creds",
    [
        OpenFGACredentials(api_token="k", client_id="a"),
        OpenFGACredentials(client_id="a", token_url="https://idp/t"),
    ],
)
def test_credentials_reject_ambiguous_or_incomplete_config(creds):
    with pytest.raises(ConfigurationError):
        creds.build_auth()


def test_credentials_from_env_and_secret_not_in_repr(monkeypatch):
    monkeypatch.setenv("CONTROL_PLANE_FGA_CLIENT_ID", "cp")
    monkeypatch.setenv("CONTROL_PLANE_FGA_CLIENT_SECRET", "s3cret")
    monkeypatch.setenv("CONTROL_PLANE_FGA_TOKEN_URL", "https://idp/t")
    monkeypatch.setenv("CONTROL_PLANE_FGA_API_AUDIENCE", "")  # empty = unset

    creds = OpenFGACredentials.from_env("CONTROL_PLANE_FGA_")

    assert creds == OpenFGACredentials(
        client_id="cp",
        client_secret="s3cret",
        token_url="https://idp/t",
    )
    assert creds.configured is True
    assert "s3cret" not in repr(creds)


# ----------------------------------------------------------------------
# OpenFGAConnection (ARCH3-11)
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connection_clients_share_one_pool_and_its_settings():
    seen: list[httpx.Request] = []
    async with OpenFGAConnection(
        "http://fga/",
        api_token="psk",
        timeout=3.0,
        max_retries=0,
        idempotent_writes=False,
        list_objects_max_results=None,
    ) as connection:
        connection._root._client._transport = _recording_transport(seen)
        a = connection.client("store-a", "model-a")
        b = connection.client("store-b")

        await a.check("user:1", "viewer", "doc:1")
        await b.check("user:1", "viewer", "doc:1")
        await a.aclose()  # a view: no-op
        await b.check("user:1", "viewer", "doc:1")

        assert a._client is b._client
        assert (a.store_id, a.model_id, b.store_id, b.model_id) == (
            "store-a",
            "model-a",
            "store-b",
            None,
        )
        assert (b.timeout, b.max_retries, b.idempotent_writes) == (3.0, 0, False)
        assert b.list_objects_max_results is None
        assert connection.api_url == "http://fga"
        assert connection.authenticated is True
        assert "authenticated=True" in repr(connection)

    assert [r.url.path for r in seen] == [
        "/stores/store-a/check",
        "/stores/store-b/check",
        "/stores/store-b/check",
    ]
    assert all(r.headers["Authorization"] == "Bearer psk" for r in seen)
    assert a._client.is_closed


@pytest.mark.asyncio
async def test_connection_ping_and_injected_http_client():
    seen: list[httpx.Request] = []
    http = httpx.AsyncClient(base_url="http://fga", transport=_recording_transport(seen))
    connection = OpenFGAConnection("http://fga", http_client=http)

    await connection.ping()
    await connection.aclose()

    assert seen[0].url.path == "/healthz"
    assert http.is_closed


def test_with_store_on_a_plain_client_returns_a_non_owning_view():
    parent = OpenFGAClient("http://fga", "s1", "m1")
    view = parent.with_store("s2")

    assert view._client is parent._client
    assert (view.store_id, view.model_id) == ("s2", None)
    assert parent._owns_client is True
    assert view._owns_client is False
