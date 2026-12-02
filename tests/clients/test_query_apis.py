"""DX3-19: consistency, batch_check, list_users and read_changes on the
OpenFGA client (wire format). Continuation tokens are dummy values."""
# ruff: noqa: S105, S106

import json

import httpx
import pytest

from py_authz.clients.openfga import OpenFGAClient, OpenFGAConnection
from py_authz.core.exceptions import ExternalServiceError, UpstreamRequestRejected
from py_authz.core.types import Consistency


def _client(handler, **kwargs) -> tuple[OpenFGAClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    http = httpx.AsyncClient(base_url="http://fga", transport=httpx.MockTransport(record))
    return OpenFGAClient("http://fga", "s1", "m1", http_client=http, **kwargs), seen


def _body(request: httpx.Request) -> dict:
    return json.loads(request.content)


@pytest.mark.asyncio
async def test_consistency_defaults_and_overrides():
    client, seen = _client(
        lambda r: httpx.Response(200, json={"allowed": True, "objects": [], "tuples": []}),
        consistency=Consistency.MINIMIZE_LATENCY,
    )

    await client.check("user:1", "viewer", "doc:1")
    await client.check("user:1", "viewer", "doc:1", consistency=Consistency.HIGHER_CONSISTENCY)
    await client.list_objects("user:1", "viewer", "doc")
    await client.read_tuples(object="doc:1")

    assert [_body(r)["consistency"] for r in seen] == [
        "MINIMIZE_LATENCY",
        "HIGHER_CONSISTENCY",
        "MINIMIZE_LATENCY",
        "MINIMIZE_LATENCY",
    ]


@pytest.mark.asyncio
async def test_no_consistency_sends_nothing_and_connection_passes_it_on():
    client, seen = _client(lambda r: httpx.Response(200, json={"tree": {"root": {"x": 1}}}))

    assert await client.expand("viewer", "doc:1") == {"x": 1}
    assert "consistency" not in _body(seen[0])

    connection = OpenFGAConnection("http://fga", consistency=Consistency.HIGHER_CONSISTENCY)
    assert connection.client("s2").consistency is Consistency.HIGHER_CONSISTENCY
    await connection.aclose()


@pytest.mark.asyncio
async def test_batch_check_maps_results_in_order_and_chunks():
    def handler(request):
        body = _body(request)
        result = {}
        for item in body["checks"]:
            cid = item["correlation_id"]
            if item["tuple_key"]["object"] == "doc:bad":
                result[cid] = {"error": {"message": "type 'doc' not found"}}
            elif item["tuple_key"]["object"] == "doc:lost":
                continue
            else:
                result[cid] = {"allowed": item["tuple_key"]["user"] == "user:yes"}
        return httpx.Response(200, json={"result": result})

    client, seen = _client(handler)
    checks = [{"user": "user:yes", "relation": "viewer", "object": f"doc:{i}"} for i in range(60)]
    checks[1] = {"user": "user:no", "relation": "viewer", "object": "doc:1"}
    checks[2] = {
        "user": "user:yes",
        "relation": "viewer",
        "object": "doc:bad",
        "contextual_tuples": [{"user": "user:yes", "relation": "viewer", "object": "doc:bad"}],
        "context": {"ip": "1.2.3.4"},
    }
    checks[3] = {"user": "user:yes", "relation": "viewer", "object": "doc:lost"}

    results = await client.batch_check(checks, consistency=Consistency.HIGHER_CONSISTENCY)

    assert len(seen) == 2  # 50 + 10
    first = _body(seen[0])
    assert len(first["checks"]) == 50
    assert first["authorization_model_id"] == "m1"
    assert first["consistency"] == "HIGHER_CONSISTENCY"
    assert first["checks"][2]["contextual_tuples"]["tuple_keys"][0]["object"] == "doc:bad"
    assert first["checks"][2]["context"] == {"ip": "1.2.3.4"}
    assert results[0] is True and results[1] is False
    assert isinstance(results[2], UpstreamRequestRejected)
    assert "type 'doc' not found" in str(results[2])
    assert isinstance(results[3], ExternalServiceError)
    assert results[59] is True
    assert seen[0].url.path == "/stores/s1/batch-check"


@pytest.mark.asyncio
async def test_list_users_flattens_subjects():
    client, seen = _client(
        lambda r: httpx.Response(
            200,
            json={
                "users": [
                    {"object": {"type": "user", "id": "alice"}},
                    {"userset": {"type": "group", "id": "eng", "relation": "member"}},
                    {"wildcard": {"type": "user"}},
                ]
            },
        )
    )

    users = await client.list_users(
        "doc:roadmap",
        "viewer",
        ["user", "group#member"],
        contextual_tuples=[{"user": "user:bob", "relation": "viewer", "object": "doc:roadmap"}],
        context={"now": "x"},
        consistency=Consistency.MINIMIZE_LATENCY,
    )

    assert users == ["user:alice", "group:eng#member", "user:*"]
    body = _body(seen[0])
    assert body["object"] == {"type": "doc", "id": "roadmap"}
    assert body["user_filters"] == [{"type": "user"}, {"type": "group", "relation": "member"}]
    assert body["contextual_tuples"][0]["user"] == "user:bob"
    assert body["context"] == {"now": "x"}
    assert seen[0].url.path == "/stores/s1/list-users"

    await client.list_users("doc:roadmap", "viewer", ["user"])
    assert set(_body(seen[1])) == {"object", "relation", "user_filters", "authorization_model_id"}


@pytest.mark.asyncio
async def test_read_changes_normalizes_operations():
    client, seen = _client(
        lambda r: httpx.Response(
            200,
            json={
                "changes": [
                    {
                        "tuple_key": {"user": "user:a", "relation": "viewer", "object": "doc:1"},
                        "operation": "TUPLE_OPERATION_WRITE",
                        "timestamp": "t1",
                    },
                    {
                        "tuple_key": {"user": "user:a", "relation": "viewer", "object": "doc:1"},
                        "operation": "TUPLE_OPERATION_DELETE",
                    },
                ],
                "continuation_token": "tok-2",
            },
        )
    )

    page = await client.read_changes(type="doc", page_size=10, continuation_token="tok-1")
    empty_client, empty_seen = _client(lambda r: httpx.Response(200, json={}))
    empty = await empty_client.read_changes()

    assert [c["operation"] for c in page["changes"]] == ["write", "delete"]
    assert page["changes"][0]["timestamp"] == "t1"
    assert page["continuation_token"] == "tok-2"
    assert seen[0].url.path == "/stores/s1/changes"
    assert dict(seen[0].url.params) == {
        "type": "doc",
        "page_size": "10",
        "continuation_token": "tok-1",
    }
    assert empty == {"changes": [], "continuation_token": None}
    assert empty_seen[0].url.query == b""
