"""KeycloakAdminClient (CP-20) against an in-memory realm."""

import httpx
import pytest

from py_authz.clients.keycloak import KeycloakAdminClient, owned_by_tenant
from py_authz.core.exceptions import (
    ConfigurationError,
    ExternalServiceError,
    ServiceTimeout,
    ServiceUnavailable,
    UpstreamRequestRejected,
)
from tests.fake_keycloak import ISSUER, FakeKeycloak

pytestmark = pytest.mark.asyncio


@pytest.fixture
def kc():
    return FakeKeycloak()


@pytest.fixture
def client(kc):
    return KeycloakAdminClient(
        ISSUER + "/", "prov", "s3cret", max_retries=0, http_client=kc.http_client()
    )


@pytest.mark.parametrize(
    "issuer", ["https://kc.example.com", "/realms/x", "https://kc/realms/", "https://kc/realms/a/b"]
)
async def test_rejects_a_non_keycloak_issuer(issuer):
    with pytest.raises(ConfigurationError, match="Not a Keycloak issuer"):
        KeycloakAdminClient(issuer, "prov", "s3cret")


async def test_closes_only_a_client_it_created(client):
    await client.aclose()
    assert not client._client.is_closed

    own = KeycloakAdminClient(ISSUER, "prov", "s3cret")
    await own.aclose()
    assert own._client.is_closed


async def test_user_lifecycle(client, kc):
    user_id = await client.create_user(username="jane", email="jane@x.io", first_name="Jane")

    assert kc.users[user_id]["requiredActions"] == ["UPDATE_PASSWORD"]
    assert (await client.find_user(username="JANE"))["id"] == user_id
    assert (await client.find_user(email="Jane@x.io"))["id"] == user_id
    assert await client.find_user(username="bob") is None

    await client.send_invite(user_id)
    assert kc.invited == [user_id]

    await client.delete_user(user_id)
    assert kc.users == {}


async def test_roles_groups_and_memberships(client, kc):
    await client.create_role("acme:ed/itor", tenant_id="acme", description="Edits")
    role = await client.get_role("acme:ed/itor")
    assert owned_by_tenant(role, "acme") and not owned_by_tenant(role, "other")
    root = await client.create_group("acme", tenant_id="acme")
    child = await client.create_group("Eng team", tenant_id="acme", parent_id=root)
    assert (await client.get_group("acme", "Eng team"))["id"] == child
    assert await client.get_group("acme", "nope") is None
    user_id = await client.create_user(username="jane")

    await client.add_group_role(child, role)
    await client.add_user_role(user_id, role)
    await client.add_user_to_group(user_id, child)
    assert await client.group_role_names(child) == {"acme:ed/itor"}
    assert "acme:ed/itor" in await client.user_role_names(user_id)
    assert await client.user_group_ids(user_id) == {child}

    await client.remove_group_role(child, role)
    await client.remove_user_role(user_id, role)
    await client.remove_user_from_group(user_id, child)
    assert await client.group_role_names(child) == set()
    assert "acme:ed/itor" not in await client.user_role_names(user_id)
    assert await client.user_group_ids(user_id) == set()

    await client.delete_group(child)
    await client.delete_role("acme:ed/itor")
    assert await client.get_role("acme:ed/itor") is None


async def test_reads_every_page_of_groups(client, kc):
    user_id = kc.add_user("jane")
    kc.user_groups[user_id] = {f"g{i}" for i in range(250)}
    assert len(await client.user_group_ids(user_id)) == 250


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (httpx.ReadTimeout("slow"), ServiceTimeout),
        (httpx.ConnectError("refused"), ServiceUnavailable),
        (httpx.Response(401), ConfigurationError),
        (httpx.Response(403), ConfigurationError),
        (httpx.Response(500, text="stack trace"), ExternalServiceError),
        (httpx.Response(400, text="not json"), UpstreamRequestRejected),
        (httpx.Response(400, json=["odd"]), UpstreamRequestRejected),
        (httpx.Response(400, json={}), UpstreamRequestRejected),
    ],
)
async def test_errors_map_to_library_exceptions(client, kc, failure, expected):
    kc.failures["GET /roles/r"] = failure
    with pytest.raises(expected) as caught:
        await client.get_role("r")
    assert "stack trace" not in str(caught.value)


async def test_a_conflict_carries_keycloaks_reason(client, kc):
    kc.add_user("jane", "jane@x.io")
    with pytest.raises(UpstreamRequestRejected) as caught:
        await client.create_user(username="other", email="jane@x.io")
    assert caught.value.status_code == 409
    assert caught.value.detail == "User exists with same email"


async def test_create_without_a_location_is_an_error(client, kc):
    kc.failures["POST /users"] = httpx.Response(201)
    with pytest.raises(ExternalServiceError, match="no Location"):
        await client.create_user(username="jane")


async def test_only_reads_are_retried(kc, monkeypatch):
    client = KeycloakAdminClient(ISSUER, "p", "s", max_retries=1, http_client=kc.http_client())
    kc.failures["GET /roles/r"] = kc.failures["POST /roles"] = httpx.ConnectError("refused")
    with pytest.raises(ServiceUnavailable):
        await client.get_role("r")
    with pytest.raises(ServiceUnavailable):
        await client.create_role("r", tenant_id="t")
    assert kc.requests == [("GET", "/roles/r")] * 2 + [("POST", "/roles")]
