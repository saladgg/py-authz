"""DX3-17 against a real OpenFGA: a generated model with a condition is
accepted, conditional grants evaluate with request context, and a
conditional subject renders in the DSL."""

import pytest

from py_authz.api import Authz
from py_authz.core.enforcement import AuthzEngine
from py_authz.core.model_sync import ModelSync
from py_authz.core.types import ContextualTuple, Identity
from py_authz.modeling import Condition, Relation, ResourceModel
from py_authz.modeling.registry import registry

from .conftest import requires_openfga

live_non_expired = Condition(
    "live_non_expired",
    "current_time < grant_time + grant_duration",
    {"current_time": "timestamp", "grant_time": "timestamp", "grant_duration": "duration"},
)


class LiveConditionalDocument(ResourceModel):
    type = "live_conditional_document"

    viewer = Relation("viewer", subjects=["user", "user:*", live_non_expired.on("user")])


registry.register(LiveConditionalDocument)

ANNE = Identity(id="user:anne")
GRANT = live_non_expired.ref(grant_time="2026-01-01T00:00:00Z", grant_duration="1h")


@pytest.fixture
async def live_authz(live_client):
    await ModelSync(live_client).sync(force=True)
    return Authz(AuthzEngine(fga_client=live_client))


@requires_openfga
@pytest.mark.asyncio
async def test_conditional_grant_evaluates_with_context(live_authz):
    doc = LiveConditionalDocument(id="timed")
    await live_authz.grant(ANNE, "viewer", doc, condition=GRANT)
    try:
        inside = {"current_time": "2026-01-01T00:30:00Z"}
        after = {"current_time": "2026-01-01T02:00:00Z"}
        assert await live_authz.can("viewer", ANNE, doc, context=inside)
        assert not await live_authz.can("viewer", ANNE, doc, context=after)
    finally:
        await live_authz.revoke(ANNE, "viewer", doc)


@requires_openfga
@pytest.mark.asyncio
async def test_conditional_contextual_tuple_and_public_wildcard(live_authz):
    doc = LiveConditionalDocument(id="ctx")
    contextual = [ContextualTuple(ANNE.id, "viewer", doc.to_resource().to_fga_object(), GRANT)]
    assert await live_authz.can(
        "viewer",
        ANNE,
        doc,
        contextual_tuples=contextual,
        context={"current_time": "2026-01-01T00:10:00Z"},
    )

    public = LiveConditionalDocument(id="public")
    await live_authz.grant(Identity(id="user:*"), "viewer", public)
    try:
        assert await live_authz.can("viewer", Identity(id="user:someone"), public)
    finally:
        await live_authz.revoke(Identity(id="user:*"), "viewer", public)
