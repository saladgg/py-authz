"""tuple_rules (CP-20): the model's own rules, applied offline."""

import pytest

from py_authz.core.tuple_rules import allowed_subjects, relation_rejection, tuple_rejection
from py_authz.modeling.base import Relation, ResourceModel
from py_authz.modeling.conditions import Condition
from py_authz.modeling.generator import generate_model

office_hours = Condition("office_hours", "hour >= start", {"hour": "int", "start": "int"})


class Team(ResourceModel):
    type = "team"
    member = Relation("member")


class Doc(ResourceModel):
    type = "doc"
    owner = Relation("owner")
    viewer = Relation(
        "viewer",
        union=["owner"],
        subjects=["user", "user:*", "team#member", office_hours.on("user")],
    )
    can_read = Relation("can_read", union=["viewer"], subjects=[])


MODEL = generate_model(models=[Team, Doc])


@pytest.mark.parametrize(
    "user", ["user:jane", "user:*", "team:a#member"], ids=["user", "wildcard", "userset"]
)
def test_accepts_declared_subjects(user):
    assert tuple_rejection(MODEL, user=user, relation="viewer", object="doc:a:b") is None


def test_accepts_a_declared_condition():
    problem = tuple_rejection(
        MODEL,
        user="user:jane",
        relation="viewer",
        object="doc:a",
        condition="office_hours",
        condition_context={"start": 9},
    )
    assert problem is None


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"object": "page:1"}, "type 'page' is not in the authorization model"),
        ({"relation": "reader"}, "has no relation 'reader' (relations: can_read, owner, viewer)"),
        ({"relation": "can_read"}, "computed from other relations"),
        ({"user": "team:a"}, "doesn't accept 'team'"),
        ({"relation": "owner", "user": "user:*"}, "doesn't accept 'user:*' (accepts: user)"),
        (
            {"relation": "owner", "condition": "office_hours"},
            "doesn't accept 'user with office_hours'",
        ),
        (
            {"condition": "office_hours", "condition_context": {"end": 1}},
            "no parameter end (parameters: hour, start)",
        ),
    ],
)
def test_explains_a_rejection(kwargs, expected):
    base = {"user": "user:jane", "relation": "viewer", "object": "doc:a"}
    assert expected in tuple_rejection(MODEL, **{**base, **kwargs})


def test_unknown_type_has_no_subjects_and_an_empty_model_lists_none():
    assert allowed_subjects(MODEL, "page", "viewer") == []
    assert "(types: none)" in relation_rejection({}, "viewer", "doc:a")
