"""Preview: what a template would do, and what makes it refuse."""

import dataclasses

import httpx
import pytest

from py_authz.control_plane.rbac_model import SYSTEM_OBJECT_ID, System, Tenant
from py_authz.core.types import Identity
from tests.control_plane.conftest import ALICE

from .conftest import FULL

pytestmark = pytest.mark.asyncio

HEAD = "version: 1\ntenant: {id: acme}\n"
MERGE = FULL.replace("tenant: {id: acme}", "tenant: {id: acme, if_exists: merge}")
OURS = {"py_authz_tenant": ["acme"]}


def found(plan, severity="error"):
    return [(i.code, i.path) for i in plan.log.items if i.severity == severity]


def statuses(plan):
    return {a.target: a.status for a in plan.actions}


async def test_a_new_tenant_is_all_creates_and_nothing_is_written(stack):
    plan = await stack.plan()

    assert plan.valid and plan.digest and plan.log.items == []
    assert set(statuses(plan).values()) == {"create"}
    assert [a.target for a in plan.actions if a.kind.startswith("keycloak")] == [
        "acme:editor",
        "acme:auditor",
        "/acme",
        "/acme/eng",
        "/acme/eng has acme:editor",
        "jane",
        "jane in /acme/eng",
        "bob",
        "bob has acme:auditor",
    ]
    assert stack.kc.writes == [] and stack.fga.stores == {}


async def test_the_digest_follows_the_template_and_live_state(stack):
    first = await stack.plan()
    assert (await stack.plan()).digest == first.digest
    assert (await stack.plan(FULL.replace("Reads", "Audits"))).digest != first.digest
    stack.kc.add_user("jane", "jane@acme.io")
    assert (await stack.plan()).digest != first.digest


async def test_an_unparsable_or_misnamed_tenant_stops_early(stack):
    plan = await stack.plan("a: [")
    assert (plan.valid, plan.digest, plan.tenant_id) == (False, None, None)
    plan = await stack.plan("version: 1\ntenant: {id: '../etc'}")
    assert found(plan) == [("schema", "tenant.id")] and plan.digest is None


async def test_a_finished_onboarding_previews_as_all_exists(stack):
    await stack.onboard()
    assert found(await stack.plan()) == [("tenant_exists", "tenant.id")]

    await stack.administer()
    plan = await stack.plan(MERGE)
    assert plan.valid, plan.log.items
    assert {a.kind for a in plan.actions if a.status == "create"} == {"check"}


async def test_an_existing_relationship_with_another_condition_is_a_conflict(stack):
    await stack.onboard()
    await stack.administer()
    plan = await stack.plan(MERGE.replace("start: 9", "start: 8"))
    assert found(plan) == [("conflict", "relationships[1]")]


async def test_model_problems_are_reported_once_each(stack):
    plan = await stack.plan(
        HEAD + "users: [{username: a, roles: [r]}, {username: b, roles: [r]}]\n"
        "roles: [{name: r, permissions: [{relation: reader, object: 'doc:1'}]}]\n"
        "relationships: [{user: 'user:*', relation: viewer, object: 'doc:1'}]\n"
        "checks: [{user: 'user:a', relation: viewer, object: 'page:1'}]\n"
    )
    assert found(plan) == [("model", "roles[0].permissions[0]"), ("model", "checks[0]")]
    assert found(plan, "warning") == [("public_access", "relationships[0]")]


async def test_a_typo_does_not_hide_model_problems_but_stops_before_any_lookup(stack):
    plan = await stack.plan(
        HEAD + "colour: red\n"
        "users: [{username: a, groups: [typo]}, {username: b, email: nope}]\n"
        "relationships: [{user: 'user:a', relation: reader, object: 'doc:1'}]\n"
    )
    assert sorted(found(plan)) == [
        ("model", "relationships[0]"),
        ("schema", "colour"),
        ("schema", "users[1].email"),
        ("unknown_reference", "users[0].groups[0]"),
    ]
    assert plan.actions == [] and plan.digest is None


async def test_an_existing_tenant_does_not_hide_model_problems_from_its_admins(stack):
    await stack.onboard()
    text = HEAD + "relationships: [{user: 'user:a', relation: reader, object: 'doc:1'}]"
    assert found(await stack.plan(text)) == [("tenant_exists", "tenant.id")]
    await stack.administer()
    assert found(await stack.plan(text)) == [
        ("tenant_exists", "tenant.id"),
        ("model", "relationships[0]"),
    ]


async def test_undeclared_subjects_warn(stack):
    plan = await stack.plan(
        HEAD + "relationships: [{user: 'user:zed', relation: viewer, object: 'doc:1'}]\n"
        "operators: [{subject: zed, role: viewer}]"
    )
    assert plan.valid
    assert found(plan, "warning") == [
        ("undeclared_user", "relationships[0].user"),
        ("undeclared_user", "operators[0].subject"),
    ]


async def test_an_existing_tenant_is_checked_against_its_own_model(stack):
    await stack.manager.provision("acme")
    await stack.administer()
    store = stack.fga.stores["store-0"]
    store.model = {**store.model, "type_definitions": store.model["type_definitions"][:2]}
    plan = await stack.plan(MERGE)
    assert found(plan, "warning") == [("model_drift", "tenant.id")]
    assert {code for code, _ in found(plan)} == {"model"}

    store.model = None
    assert ("model_drift", "tenant.id") in found(await stack.plan(MERGE), "warning")


# -- Keycloak ----------------------------------------------------------------


async def test_a_foreign_group_or_role_is_never_adopted(stack):
    stack.kc.add_group("acme")
    stack.kc.add_role("acme:editor", {"py_authz_tenant": ["other"]})
    plan = await stack.plan()
    assert found(plan) == [("not_managed", "roles[0].name"), ("not_managed", "tenant.id")]


async def test_a_leftover_role_warns(stack):
    stack.kc.add_role("acme:auditor", OURS)
    plan = await stack.plan()
    assert plan.valid and found(plan, "warning") == [("leftover_role", "roles[1].name")]


async def test_a_leftover_group_warns(stack):
    root = stack.kc.add_group("acme", attributes=OURS)
    stack.kc.add_group("eng", root, OURS)
    plan = await stack.plan()
    assert plan.valid and found(plan, "warning") == [("leftover_group", "tenant.id")]
    assert statuses(plan)["/acme/eng"] == "exists"


@pytest.mark.parametrize(
    ("entry", "account", "expected"),
    [
        ("{username: jane, email: new@a.io}", {"email": "old@a.io"}, "account_mismatch"),
        ("{username: jane, id: other}", {}, "account_mismatch"),
        ("{username: bob, email: jane@a.io}", {"email": "jane@a.io"}, "email_taken"),
        ("{username: bob, id: x}", {}, "unknown_user"),
    ],
)
async def test_accounts_that_do_not_match_are_refused(stack, entry, account, expected):
    stack.kc.add_user("jane", **account)
    plan = await stack.plan(HEAD + f"users: [{entry}]")
    assert [code for code, _ in found(plan)] == [expected]


async def test_a_disabled_account_warns(stack):
    stack.kc.add_user("jane", enabled=False)
    plan = await stack.plan(HEAD + "users: [{username: jane}]")
    assert plan.valid and found(plan, "warning") == [("account_disabled", "users[0].username")]


async def test_refused_provisioning_credentials_are_an_issue_not_a_500(stack):
    stack.kc.failures["GET /roles/.*"] = httpx.Response(403)
    assert found(await stack.plan()) == [("keycloak_access", "users")]


async def test_without_keycloak_ids_come_from_the_template(make_stack):
    stack = make_stack(keycloak=False)
    await stack.be("owner")
    plan = await stack.plan(
        FULL.replace("{username: Jane,", "{username: Jane, id: sub-1,").replace(
            "{username: bob,", "{username: bob, "
        )
    )
    assert plan.valid and plan.user_ids == {"jane": "sub-1", "bob": "bob"}
    assert found(plan, "warning") == [("keycloak_disabled", "users")]
    assert not any(a.kind.startswith("keycloak") for a in plan.actions)
    # jane's username alone wouldn't say who may operate the tenant.
    assert found(await stack.plan()) == [("operator_identity", "operators[0].subject")]


async def test_operators_in_another_realm_need_their_own_subject(make_stack):
    stack = make_stack(operators_share_realm=False)
    await stack.be("owner")
    assert found(await stack.plan()) == [("operator_identity", "operators[0].subject")]


# -- Permissions -------------------------------------------------------------


async def test_an_operator_can_onboard_openfga_only(make_stack):
    stack = make_stack()
    await stack.be("operator")
    text = HEAD + "relationships: [{user: 'user:x', relation: viewer, object: 'doc:1'}]"
    assert (await stack.plan(text)).valid

    plan = await stack.plan()
    assert found(plan) == [("forbidden", "users"), ("forbidden", "operators[0].role")]
    # Refused before any lookup: the preview can't be used to probe accounts.
    assert plan.actions == [] and stack.kc.requests == []


async def test_merging_needs_the_tenants_admin_role(make_stack):
    stack = make_stack()
    await stack.be("operator")
    await stack.manager.provision("acme")
    text = "version: 1\ntenant: {id: acme, if_exists: merge}\noperators: [{subject: x, role: %s}]"
    assert ("forbidden", "tenant.id") in found(await stack.plan(text % "viewer"))

    await stack.rbac.grant(ALICE, "admin", Tenant(id="acme"))
    assert (await stack.plan(text % "viewer")).valid
    assert found(await stack.plan(text % "admin")) == [("forbidden", "operators[0].role")]


async def test_a_service_account_needs_every_scope_it_uses(stack):
    identity = Identity(id="service_account:sa_1")
    await stack.rbac.grant(identity, "owner", System(id=SYSTEM_OBJECT_ID))
    stack.principal = dataclasses.replace(
        stack.principal, identity=identity, kind="service_account", scopes=("tenants:write",)
    )
    assert found(await stack.plan()) == [
        ("forbidden", "relationships"),
        ("forbidden", "users"),
        ("forbidden", "operators"),
    ]
    stack.principal = dataclasses.replace(
        stack.principal,
        scopes=("tenants:write", "tuples:write", "identity:write", "operators:write"),
    )
    assert (await stack.plan()).valid
