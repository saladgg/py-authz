"""The authorization model the end-to-end tests onboard tenants onto:
groups as subjects, a computed relation and a condition (ABAC policy)."""

from py_authz.modeling.base import Relation, ResourceModel
from py_authz.modeling.conditions import Condition
from py_authz.modeling.registry import registry

office_hours = Condition("office_hours", "hour >= start", {"hour": "int", "start": "int"})


class Team(ResourceModel):
    type = "team"
    member = Relation("member")


class Document(ResourceModel):
    type = "document"
    owner = Relation("owner")
    editor = Relation("editor", union=["owner"], subjects=["user", "team#member"])
    viewer = Relation("viewer", union=["editor"], subjects=["user", office_hours.on("user")])


registry.register(Team)
registry.register(Document)
