"""Apply: what gets written, and that a failure leaves nothing behind."""

import asyncio

import httpx
import pytest

from py_authz.control_plane.onboarding import provisioner as provisioner_module
from py_authz.control_plane.onboarding.provisioner import PLAN_CHANGED
from py_authz.control_plane.rbac_model import Tenant
from py_authz.core.exceptions import ServiceUnavailable
from py_authz.core.types import Identity

from .conftest import FULL

pytestmark = pytest.mark.asyncio

MERGE = FULL.replace("tenant: {id: acme}", "tenant: {id: acme, if_exists: merge}")
#: A check that can't hold, so everything before it must be undone.
FAILING = "\n  - {user: 'user:bob', relation: owner, object: 'doc:plan'}\n"


def nothing_left(stack):
    kc = stack.kc
    return not (kc.users or kc.groups or kc.roles or stack.fga.stores)


async def test_a_full_onboarding(stack):
    result = await stack.onboard()

    assert "failed" not in result
    assert result["checks_passed"] == 3 and result["already_existed"] == 0
    assert result["created"]["relationship"] == 5 and result["created"]["keycloak_user"] == 2
    jane, bob = stack.user_id("jane"), stack.user_id("bob")
    # Relationships name the account's id (the token `sub`), not its username.
    assert await stack.tuples() == {
        (f"user:{jane}", "member", "team:eng"),
        (f"user:{jane}", "editor", "doc:plan"),
        (f"user:{bob}", "viewer", "doc:plan"),
        ("team:eng#member", "editor", "doc:wiki"),
        (f"user:{bob}", "viewer", "doc:wiki"),
    }
    group = next(g for g in stack.kc.groups.values() if g["path"] == "/acme/eng")
    assert group["attributes"] == {"py_authz_tenant": ["acme"]}
    assert stack.kc.group_roles[group["id"]] == {"acme:editor"}
    assert stack.kc.user_groups[jane] == {group["id"]}
    assert "acme:auditor" in stack.kc.user_roles[bob]
    assert await stack.rbac.can("admin", Identity(id=f"user:{jane}"), Tenant(id="acme"))
    assert result["warnings"] == [
        "2 new accounts have no password yet. Set one, or send a reset email, in Keycloak"
    ]


async def test_merging_again_changes_nothing(stack):
    await stack.onboard()
    await stack.administer()
    before, writes = await stack.tuples(), len(stack.kc.writes)
    result = await stack.onboard(MERGE)
    assert result["created"] == {} and result["warnings"] == []
    assert await stack.tuples() == before and len(stack.kc.writes) == writes


async def test_a_failed_check_undoes_a_new_tenant_completely(stack):
    result = await stack.onboard(FULL + FAILING)

    assert result["failed"] == {
        "user:bob can owner doc:plan": "checks[3] expected allowed, but it is denied"
    }
    assert result["rolled_back"] > 0 and result["rollback_failed"] == []
    assert nothing_left(stack)
    assert await stack.tenants.get("acme") is None and await stack.models.get("acme") is None


async def test_undoing_a_merge_keeps_what_was_there(stack):
    await stack.onboard()
    await stack.administer()
    tuples, users = await stack.tuples(), dict(stack.kc.users)
    groups, memberships = dict(stack.kc.groups), dict(stack.kc.user_groups)
    text = (
        MERGE.replace(
            "groups:\n",
            "  - {username: eve, groups: [eng, ops], roles: [auditor]}\ngroups:\n"
            "  - {name: ops, roles: [auditor]}\n",
            1,
        )
        + FAILING
    )
    result = await stack.onboard(text)

    assert result["failed"] and result["rollback_failed"] == []
    assert await stack.tuples() == tuples
    assert (stack.kc.users, stack.kc.groups) == (users, groups)
    assert {k: v for k, v in stack.kc.user_groups.items() if k in users} == memberships


async def test_a_failure_after_an_operator_role_revokes_it(stack, monkeypatch):
    async def grant_then_fail(*args, _grant=stack.rbac.grant, **kwargs):
        await _grant(*args, **kwargs)
        raise RuntimeError("secret detail")

    monkeypatch.setattr(stack.rbac, "grant", grant_then_fail)
    result = await stack.onboard()

    assert result["error"] == "Internal error; see the control-plane log"
    page = await stack.rbac.read_tuples(object="tenant:acme")
    assert page["tuples"] == [] and nothing_left(stack)


async def test_a_plan_that_changed_is_not_applied(stack):
    result = await stack.provisioner.apply(
        FULL, tenant_id="acme", digest="stale", reason="r", principal=stack.principal
    )
    assert result["failed"] == {"plan": PLAN_CHANGED} and nothing_left(stack)


async def test_a_dependency_down_while_planning_fails_safely(stack):
    digest = (await stack.plan()).digest
    stack.kc.failures["GET /roles/.*"] = httpx.ConnectError("10.0.0.7 refused")
    result = await stack.provisioner.apply(
        FULL, tenant_id="acme", digest=digest, reason="r", principal=stack.principal
    )
    assert result["error"] == "keycloak is unavailable. Try again shortly"


async def test_a_tenant_created_meanwhile_is_left_alone(stack, monkeypatch):
    async def ensure(tenant_id, _ensure=stack.manager.ensure):
        await _ensure(tenant_id)
        return await _ensure(tenant_id)

    monkeypatch.setattr(stack.manager, "ensure", ensure)
    result = await stack.onboard()
    assert result["error"] == PLAN_CHANGED and result["rolled_back"] == 0
    assert await stack.tenants.get("acme") is not None


async def test_a_role_that_vanishes_after_creation(stack):
    text = "version: 1\ntenant: {id: acme}\nroles: [{name: r}]"
    stack.kc.failures["POST /roles"] = httpx.Response(201)
    result = await stack.onboard(text)
    assert result["error"] == PLAN_CHANGED
    # Its delete answers 404, so the operator is told to look.
    assert result["rollback_failed"] == ["realm role acme:r"]


async def test_keycloak_rejections_and_timeouts(stack):
    stack.kc.failures["POST /users"] = httpx.Response(400, json={"errorMessage": "Bad name"})
    result = await stack.onboard()
    assert result["error"] == "keycloak rejected the request: Bad name" and nothing_left(stack)

    stack.kc.failures["POST /users"] = httpx.ReadTimeout("slow")
    result = await stack.onboard()
    assert result["rollback_failed"] == ["jane (timed out, check it in Keycloak)"]


async def test_relationships_go_in_batches_and_an_outage_is_undone(stack, monkeypatch):
    monkeypatch.setattr(provisioner_module, "_TUPLE_BATCH", 2)
    await stack.onboard()
    assert len(await stack.tuples()) == 5

    await stack.administer()
    stack.fga.write_error = ServiceUnavailable("http://openfga:8080 down", service="openfga")
    result = await stack.onboard(MERGE.replace("doc:plan", "doc:plan2"))
    assert result["error"] == "openfga is unavailable. Try again shortly"
    assert len(await stack.tuples()) == 5


async def test_a_template_ending_in_relationships_writes_the_last_batch(stack):
    text = (
        "version: 1\ntenant: {id: acme}\n"
        "relationships: [{user: 'user:x', relation: viewer, object: 'doc:1'}]"
    )
    result = await stack.onboard(text)
    assert result["created"] == {"tenant": 1, "relationship": 1}
    assert await stack.tuples() == {("user:x", "viewer", "doc:1")}


async def test_cancellation_rolls_back_and_propagates(stack, monkeypatch):
    async def cancelled(*args, **kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(stack.rbac, "grant", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await stack.onboard()
    assert nothing_left(stack)


async def test_invites_go_out_last_and_never_fail_the_run(stack):
    stack.provisioner.send_invites = True
    stack.kc.failures["PUT /users/[^/]+/execute-actions-email"] = httpx.Response(500)
    text = FULL.replace("bob, email: bob@acme.io", "bob")
    result = await stack.onboard(text)
    assert result["warnings"] == [
        "Keycloak couldn't send an invite to jane",
        "bob has no email address, so no invite was sent",
    ]
    assert stack.kc.writes[-1][1].endswith("execute-actions-email")
