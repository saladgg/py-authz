"""DX3-19 against a real OpenFGA (v1.19 in compose): batch-check,
list-users, read-changes and consistency payloads are accepted and
answer as expected."""

import pytest

from py_authz.api import Authz
from py_authz.core.enforcement import AuthzEngine
from py_authz.core.model_sync import ModelSync
from py_authz.core.types import Consistency, Identity, Resource
from py_authz.modeling.base import Relation, ResourceModel
from py_authz.modeling.registry import registry

from .conftest import requires_openfga


class LiveQueryDocument(ResourceModel):
    type = "live_query_document"

    owner = Relation("owner")
    viewer = Relation("viewer", union=["owner"])


registry.register(LiveQueryDocument)

ALICE = Identity(id="user:alice")
BOB = Identity(id="user:bob")


@pytest.fixture
async def live_authz(live_client):
    await ModelSync(live_client).sync(force=True)
    return Authz(AuthzEngine(fga_client=live_client))


@requires_openfga
@pytest.mark.asyncio
async def test_batch_check_list_users_and_consistency(live_authz):
    doc = LiveQueryDocument(id="plan")
    await live_authz.grant(ALICE, "owner", doc)

    # Read-after-write with HIGHER_CONSISTENCY.
    assert await live_authz.can("viewer", ALICE, doc, consistency=Consistency.HIGHER_CONSISTENCY)

    results = await live_authz.bulk_enforce(
        [("viewer", ALICE, doc), ("viewer", BOB, doc), ("owner", ALICE, doc)]
    )
    assert [r.allowed for r in results] == [True, False, True]
    assert all(r.error is None for r in results)
    assert live_authz._engine._batch_check_supported is True

    # ListUsers follows the union (owner -> viewer), unlike read_tuples.
    assert await live_authz.list_users("viewer", doc) == ["user:alice"]


@requires_openfga
@pytest.mark.asyncio
async def test_batch_check_reports_a_bad_item_without_failing_the_rest(live_authz):
    doc = Resource("live_query_document", "x")
    results = await live_authz.bulk_enforce(
        [("viewer", ALICE, doc), ("no_such_relation", ALICE, doc)]
    )
    assert results[0].error is None
    assert results[1].error is not None


@requires_openfga
@pytest.mark.asyncio
async def test_read_changes_and_invalidate_from_changes(live_authz):
    doc = LiveQueryDocument(id="changes")
    start = await live_authz.read_changes(type="live_query_document", page_size=100)
    token = start["continuation_token"]

    await live_authz.grant(BOB, "viewer", doc)
    page = await live_authz.read_changes(
        type="live_query_document", continuation_token=token, page_size=100
    )
    assert any(c["user"] == "user:bob" and c["operation"] == "write" for c in page["changes"])
    # Drains to a token that yields nothing new.
    later = await live_authz.invalidate_from_changes(token, type="live_query_document")
    assert later is not None
    assert (await live_authz.read_changes(continuation_token=later, type="live_query_document"))[
        "changes"
    ] == []
