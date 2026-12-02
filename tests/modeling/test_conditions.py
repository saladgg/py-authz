"""DX3-17: OpenFGA conditions in models, grants, contextual tuples and the testkit."""

import pytest

from py_authz import ContextualTuple, Identity
from py_authz.core.exceptions import (
    ConfigurationError,
    ModelValidationError,
    UpstreamRequestRejected,
)
from py_authz.modeling import Condition, ConditionRef, Relation, ResourceModel
from py_authz.modeling.conditions import ConditionalSubject, parameter_type
from py_authz.modeling.generator import generate_model, parse_subject
from py_authz.modeling.registry import ResourceModelRegistry
from py_authz.testkit import InMemoryFGAClient, make_fake_authz
from py_authz.validation.default import DefaultModelValidator

non_expired = Condition(
    "non_expired",
    " current_time < grant_time + grant_duration ",
    {"current_time": "timestamp", "grant_time": "timestamp", "grant_duration": "duration"},
)


def _not_expired(ctx):
    return ctx["current_time"] < ctx["grant_time"] + ctx["grant_duration"]


class Folder(ResourceModel):
    type = "dx317_folder"
    viewer = Relation("viewer", subjects=["user", non_expired.on("user")])


class Doc(ResourceModel):
    type = "dx317_doc"
    parent = Relation("parent", subjects=["dx317_folder", non_expired.on("dx317_folder")])
    viewer = Relation(
        "viewer",
        subjects=["user", "user:*", non_expired.on("user"), "user:* with non_expired"],
        from_parent=("parent", "viewer"),
    )


@pytest.fixture
def reg():
    r = ResourceModelRegistry()
    r.register(Folder)
    r.register(Doc)
    return r


# ----------------------------------------------------------------------
# Declarations
# ----------------------------------------------------------------------


def test_condition_to_openfga_and_ref():
    assert non_expired.to_openfga() == {
        "name": "non_expired",
        "expression": "current_time < grant_time + grant_duration",
        "parameters": {
            "current_time": {"type_name": "TYPE_NAME_TIMESTAMP"},
            "grant_time": {"type_name": "TYPE_NAME_TIMESTAMP"},
            "grant_duration": {"type_name": "TYPE_NAME_DURATION"},
        },
    }
    assert non_expired.ref(grant_time=1) == ConditionRef("non_expired", {"grant_time": 1})
    assert non_expired.ref().to_fga() == {"name": "non_expired"}
    assert ConditionRef("c", {"a": 1}).to_fga() == {"name": "c", "context": {"a": 1}}
    assert repr(non_expired) == "<Condition non_expired>"
    assert hash(non_expired) == hash(
        Condition("non_expired", "current_time < grant_time + grant_duration")
    )
    assert non_expired != "non_expired"
    assert Condition("bare", "true").parameters == {}


def test_parameter_types():
    assert parameter_type(" List<Map<String>> ") == {
        "type_name": "TYPE_NAME_LIST",
        "generic_types": [
            {"type_name": "TYPE_NAME_MAP", "generic_types": [{"type_name": "TYPE_NAME_STRING"}]}
        ],
    }
    for bad in ("float", "set<string>", "list<string", "list<float>"):
        with pytest.raises(ModelValidationError, match="parameter type"):
            parameter_type(bad)


@pytest.mark.parametrize(
    "args, match",
    [
        (("bad name", "true"), "Invalid condition name"),
        (("ok", "  "), "empty expression"),
        (("ok", "true", {"bad-param": "int"}), "invalid parameter name"),
    ],
)
def test_condition_rejects_bad_declarations(args, match):
    with pytest.raises(ModelValidationError, match=match):
        Condition(*args)


def test_conditional_subject_is_a_string():
    subject = non_expired.on("user")
    assert isinstance(subject, ConditionalSubject)
    assert subject == "user with non_expired"
    assert subject.condition is non_expired
    with pytest.raises(ModelValidationError, match="already has a condition"):
        non_expired.on("user with other")


# ----------------------------------------------------------------------
# Generator and validator
# ----------------------------------------------------------------------


def test_parse_conditional_subjects():
    assert parse_subject("user with c") == {"type": "user", "condition": "c"}
    assert parse_subject("user:* with c") == {"type": "user", "wildcard": {}, "condition": "c"}
    with pytest.raises(ModelValidationError, match="Invalid condition"):
        parse_subject("user with not-valid")


def test_generated_model_carries_conditions_and_validates():
    model = generate_model(models=[Folder, Doc])
    DefaultModelValidator().validate(model)

    assert model["conditions"] == {"non_expired": non_expired.to_openfga()}
    doc = next(t for t in model["type_definitions"] if t["type"] == "dx317_doc")
    assert doc["metadata"]["relations"]["viewer"]["directly_related_user_types"] == [
        {"type": "user"},
        {"type": "user", "wildcard": {}},
        {"type": "user", "condition": "non_expired"},
        {"type": "user", "wildcard": {}, "condition": "non_expired"},
    ]


def test_model_without_conditions_has_no_conditions_key():
    class Plain(ResourceModel):
        type = "dx317_plain"
        viewer = Relation("viewer")

    assert "conditions" not in generate_model(models=[Plain])


def test_undeclared_and_conflicting_conditions_are_rejected():
    class Undeclared(ResourceModel):
        type = "dx317_undeclared"
        viewer = Relation("viewer", subjects=["user with ghost"])

    with pytest.raises(ModelValidationError, match="ghost"):
        generate_model(models=[Undeclared])

    other = Condition("non_expired", "false")

    class Conflict(ResourceModel):
        type = "dx317_conflict"
        viewer = Relation("viewer", subjects=[other.on("user")])

    with pytest.raises(ModelValidationError, match="declared twice"):
        generate_model(models=[Folder, Conflict])


def test_validator_checks_condition_references():
    model = generate_model(models=[Folder])
    del model["conditions"]
    with pytest.raises(ModelValidationError, match="uses condition 'non_expired'"):
        DefaultModelValidator().validate(model)

    model = generate_model(models=[Folder])
    model["conditions"]["non_expired"]["expression"] = ""
    with pytest.raises(ModelValidationError, match="has no expression"):
        DefaultModelValidator().validate(model)


# ----------------------------------------------------------------------
# Grants and contextual tuples
# ----------------------------------------------------------------------


def test_contextual_tuple_condition():
    plain = ContextualTuple("user:a", "viewer", "doc:1")
    assert plain.to_fga() == {"user": "user:a", "relation": "viewer", "object": "doc:1"}
    cond = ContextualTuple("user:a", "viewer", "doc:1", condition=non_expired.ref(grant_time=1))
    assert cond.to_fga()["condition"] == {"name": "non_expired", "context": {"grant_time": 1}}


async def test_grant_and_grant_many_write_conditional_tuples(reg):
    authz = make_fake_authz(
        model_registry=reg, strict=True, condition_evaluators={"non_expired": _not_expired}
    )
    alice, bob, carol = (Identity(id=f"user:{n}") for n in ("alice", "bob", "carol"))
    ref = non_expired.ref(grant_time=10, grant_duration=5)

    await authz.grant(alice, "viewer", Doc(id="1"), condition=ref)
    await authz.grant_many([(bob, "viewer", Doc(id="1"), ref), (carol, "viewer", Doc(id="1"))])

    stored = (await authz._engine.fga_client.read_tuples(object="dx317_doc:1"))["tuples"]
    conditions = {t["user"]: t.get("condition") for t in stored}
    assert conditions == {
        "user:alice": {"name": "non_expired", "context": {"grant_time": 10, "grant_duration": 5}},
        "user:bob": {"name": "non_expired", "context": {"grant_time": 10, "grant_duration": 5}},
        "user:carol": None,
    }

    assert await authz.can(Doc.viewer, alice, Doc(id="1"), context={"current_time": 12})
    assert not await authz.can(Doc.viewer, alice, Doc(id="1"), context={"current_time": 99})
    assert await authz.can(Doc.viewer, carol, Doc(id="1"))

    # Revoking needs no condition; it deletes the conditional tuple.
    await authz.revoke(alice, "viewer", Doc(id="1"))
    assert not await authz.can(Doc.viewer, alice, Doc(id="1"), context={"current_time": 12})


# ----------------------------------------------------------------------
# Testkit evaluation
# ----------------------------------------------------------------------


@pytest.fixture
def client(reg):
    return InMemoryFGAClient(
        model_registry=reg, strict=True, condition_evaluators={"non_expired": _not_expired}
    )


def _cond(**context):
    return {"name": "non_expired", "context": context}


async def test_tuple_context_wins_over_request_context(client):
    await client.write_tuples(
        [
            {
                "user": "user:a",
                "relation": "viewer",
                "object": "dx317_doc:1",
                "condition": _cond(grant_time=10, grant_duration=5, current_time=11),
            }
        ]
    )
    # The request's current_time can't override the tuple's.
    assert await client.check("user:a", "viewer", "dx317_doc:1", context={"current_time": 99})


async def test_conditional_wildcard_parent_and_list_queries(client):
    await client.write_tuples(
        [
            {
                "user": "user:*",
                "relation": "viewer",
                "object": "dx317_doc:public",
                "condition": _cond(grant_time=0, grant_duration=10),
            },
            {
                "user": "dx317_folder:f",
                "relation": "parent",
                "object": "dx317_doc:child",
                "condition": _cond(grant_time=0, grant_duration=10),
            },
            {"user": "user:b", "relation": "viewer", "object": "dx317_folder:f"},
        ]
    )
    early, late = {"current_time": 5}, {"current_time": 50}

    assert await client.check("user:anyone", "viewer", "dx317_doc:public", context=early)
    assert not await client.check("user:anyone", "viewer", "dx317_doc:public", context=late)
    assert await client.check("user:b", "viewer", "dx317_doc:child", context=early)
    assert not await client.check("user:b", "viewer", "dx317_doc:child", context=late)

    assert await client.list_objects("user:b", "viewer", "dx317_doc", context=early) == [
        "dx317_doc:child",
        "dx317_doc:public",
    ]
    assert await client.list_objects("user:b", "viewer", "dx317_doc", context=late) == []
    assert await client.list_users("dx317_doc:public", "viewer", ["user"], context=early) == [
        "user:*",
        "user:b",
    ]
    assert await client.list_users("dx317_doc:public", "viewer", ["user"], context=late) == []


async def test_conditional_contextual_tuple(client):
    contextual = [
        {
            "user": "user:c",
            "relation": "viewer",
            "object": "dx317_doc:9",
            "condition": _cond(grant_time=0, grant_duration=1),
        }
    ]
    assert await client.check(
        "user:c", "viewer", "dx317_doc:9", contextual_tuples=contextual, context={"current_time": 0}
    )
    assert not await client.check(
        "user:c", "viewer", "dx317_doc:9", contextual_tuples=contextual, context={"current_time": 5}
    )


async def test_rewriting_a_tuple_without_condition_clears_it(reg):
    client = InMemoryFGAClient(model_registry=reg)
    key = {"user": "user:a", "relation": "viewer", "object": "dx317_doc:1"}
    await client.write_tuples([{**key, "condition": _cond()}])
    await client.write_tuples([key])
    assert await client.check("user:a", "viewer", "dx317_doc:1")


async def test_missing_evaluator_and_missing_parameter(reg, client):
    no_evaluators = InMemoryFGAClient(model_registry=reg)
    key = {"user": "user:a", "relation": "viewer", "object": "dx317_doc:1", "condition": _cond()}
    await no_evaluators.write_tuples([key])
    with pytest.raises(ConfigurationError, match="condition_evaluators"):
        await no_evaluators.check("user:a", "viewer", "dx317_doc:1")

    await client.write_tuples([key])
    with pytest.raises(UpstreamRequestRejected, match="missing parameter"):
        await client.check("user:a", "viewer", "dx317_doc:1")


async def test_strict_mode_matches_conditional_subjects(client):
    # Folder#parent-less relation: dx317_folder#viewer allows `user` and
    # `user with non_expired`, but not some other condition.
    with pytest.raises(UpstreamRequestRejected, match="user with other"):
        await client.write_tuples(
            [
                {
                    "user": "user:a",
                    "relation": "viewer",
                    "object": "dx317_folder:1",
                    "condition": {"name": "other"},
                }
            ]
        )
    with pytest.raises(UpstreamRequestRejected, match="user with other"):
        await client.check(
            "user:a",
            "viewer",
            "dx317_folder:1",
            contextual_tuples=[
                {
                    "user": "user:a",
                    "relation": "viewer",
                    "object": "dx317_folder:1",
                    "condition": {"name": "other"},
                }
            ],
        )
