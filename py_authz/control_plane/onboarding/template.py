"""
The onboarding template: its schema, the checks that need no live system,
and the starter template operators download.

One template describes one tenant:

    version: 1
    tenant: {id: acme-corp}
    users: [...]           # Keycloak accounts, referred to by username
    groups: [...]          # Keycloak groups, optionally mirrored in OpenFGA
    roles: [...]           # Keycloak realm roles + the permissions they grant
    relationships: [...]   # OpenFGA tuples, optionally with a condition (policy)
    operators: [...]       # control-plane roles on this tenant
    checks: [...]          # access that must hold once everything is in place

The authorization *model* isn't part of it: models are code
(`ResourceModel`) and every tenant gets the registered one, so a
per-tenant model here would be overwritten by the next migration.
"""

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from py_authz.control_plane.onboarding.document import parse_document
from py_authz.control_plane.onboarding.issues import IssueLog
from py_authz.control_plane.responses import Role as OperatorRole
from py_authz.core.tuple_rules import allowed_subjects, split_object

#: Tuples one template may expand to (roles multiply by their holders).
MAX_TUPLES = 5000

Username = Annotated[
    # No `:`, `#` or `*`: usernames appear in subjects as `user:<username>`.
    str,
    StringConstraints(min_length=1, max_length=255, pattern=r"^[^\s:#*/\\<>\"]+$"),
]
Name = Annotated[
    str,
    StringConstraints(max_length=100, pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9 _.\-]*[A-Za-z0-9])?$"),
]
Email = Annotated[
    str, StringConstraints(max_length=254, pattern=r"^[^\s@<>\",;]+@[^\s@<>\",;]+\.[^\s@<>\",;]+$")
]
RelationName = Annotated[str, StringConstraints(max_length=50, pattern=r"^[^\s:#@]+$")]
#: `type:id`. No wildcard: an object is always one object.
ObjectRef = Annotated[str, StringConstraints(max_length=256, pattern=r"^[^\s:#@]+:[^\s#*][^\s#]*$")]
#: `type:id`, `type:*` or `type:id#relation`.
SubjectRef = Annotated[
    str, StringConstraints(max_length=512, pattern=r"^[^\s:#@]+:(?:\*|[^\s#*]+(?:#[^\s:#@]+)?)$")
]


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class TenantSection(_Section):
    id: str
    #: `fail` refuses a tenant that already exists; `merge` adds what's
    #: missing to it (nothing is ever removed or changed).
    if_exists: Literal["fail", "merge"] = "fail"


class UserEntry(_Section):
    username: Username
    email: Email | None = None
    first_name: str | None = Field(None, max_length=255)
    last_name: str | None = Field(None, max_length=255)
    #: The user's token `sub`, for an identity provider this deployment
    #: doesn't provision. With Keycloak provisioning it is only verified.
    id: Username | None = None
    groups: list[Name] = Field(default_factory=list, max_length=100)
    roles: list[Name] = Field(default_factory=list, max_length=100)


class FgaBinding(_Section):
    """Mirror a group's or role's holders as tuples on an OpenFGA object:
    `user:<holder> <relation> <object>`."""

    object: ObjectRef
    relation: RelationName


class GroupEntry(_Section):
    name: Name
    roles: list[Name] = Field(default_factory=list, max_length=100)
    openfga: FgaBinding | None = None


class Permission(_Section):
    relation: RelationName
    object: ObjectRef


class RoleEntry(_Section):
    name: Name
    description: str | None = Field(None, max_length=255)
    openfga: FgaBinding | None = None
    permissions: list[Permission] = Field(default_factory=list, max_length=200)


class ConditionEntry(_Section):
    name: RelationName
    context: dict[str, Any] = Field(default_factory=dict)


class RelationshipEntry(_Section):
    user: SubjectRef
    relation: RelationName
    object: ObjectRef
    condition: ConditionEntry | None = None


class OperatorEntry(_Section):
    #: A username from `users`, or an operator's token `sub`.
    subject: Username
    role: OperatorRole


class CheckEntry(_Section):
    user: SubjectRef
    relation: RelationName
    object: ObjectRef
    allowed: bool = True
    context: dict[str, Any] = Field(default_factory=dict)


class TenantTemplate(_Section):
    version: Literal["1"]
    tenant: TenantSection
    users: list[UserEntry] = Field(default_factory=list, max_length=500)
    groups: list[GroupEntry] = Field(default_factory=list, max_length=200)
    roles: list[RoleEntry] = Field(default_factory=list, max_length=200)
    relationships: list[RelationshipEntry] = Field(default_factory=list, max_length=MAX_TUPLES)
    operators: list[OperatorEntry] = Field(default_factory=list, max_length=50)
    checks: list[CheckEntry] = Field(default_factory=list, max_length=200)

    @property
    def has_identities(self) -> bool:
        return bool(self.users or self.groups or self.roles)

    def usernames(self) -> set[str]:
        return {u.username.lower() for u in self.users}

    def effective_roles(self, user: UserEntry) -> set[str]:
        """Role names a user holds directly or through a group."""
        by_group = {g.name: g.roles for g in self.groups}
        return set(user.roles).union(*(by_group.get(g, []) for g in user.groups))


@dataclass(frozen=True)
class TemplateTuple:
    """A tuple as the template names it: `user:<username>` still refers to
    a `users` entry (see `resolve_ref`)."""

    user: str
    relation: str
    object: str
    condition: ConditionEntry | None
    #: Template path it came from, for error messages.
    path: str

    def key(self, ids: dict[str, str]) -> tuple[str, str, str]:
        return (resolve_ref(self.user, ids), self.relation, resolve_ref(self.object, ids))


def resolve_ref(ref: str, ids: dict[str, str]) -> str:
    """Replace the username in `user:<username>` with the user's id. Any
    other reference, or an unknown username, is returned unchanged."""
    type_name, rest = split_object(ref)
    if type_name != "user":
        return ref
    name, sep, relation = rest.partition("#")
    return f"user:{ids.get(name.lower(), name)}{sep}{relation}"


# ----------------------------------------------------------------------
# Parsing + offline validation
# ----------------------------------------------------------------------


def parse_template(text: str) -> tuple[TenantTemplate | None, IssueLog]:
    """
    Parse and check a template without touching any live system. Reports as
    much as it can in one go, so a template isn't fixed one error at a
    time: what doesn't match the schema is reported and left out, and the
    rest is returned for further checks. The result is `None` when there's
    no usable `version` and `tenant`.
    """
    data, log = parse_document(text)
    if data is None:
        return None, log
    _check_duplicates(data, log)
    _check_references(data, log)
    try:
        return TenantTemplate.model_validate(data), log
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_input=False)
    for error in errors:
        path = _path(error["loc"])
        log.error("schema", _schema_message(error, path), path)
    if not _drop_invalid(data, errors, log):
        return None, log
    return TenantTemplate.model_validate(data), log


def _drop_invalid(data: dict[str, Any], errors: list[Any], log: IssueLog) -> bool:
    """Remove unknown fields, and the list entries with any other error.
    `False` if the error is in `version` or `tenant`, which are required."""
    malformed: dict[str, set[int]] = {}
    for error in errors:
        section, *rest = error["loc"]
        if error["type"] == "extra_forbidden":
            parent: Any = data
            for part in error["loc"][:-1]:
                parent = parent[part]
            del parent[error["loc"][-1]]
        elif section in ("version", "tenant"):
            return False
        elif rest:
            malformed.setdefault(section, set()).add(rest[0])
        else:  # the section itself isn't a list, or is too long
            del data[section]
    for section, indexes in malformed.items():
        log.kept[section] = [i for i in range(len(data[section])) if i not in indexes]
        data[section] = [data[section][i] for i in log.kept[section]]
    return True


def _path(loc: Iterable[str | int]) -> str:
    path = ""
    for part in loc:
        path += f"[{part}]" if isinstance(part, int) else f".{part}" if path else str(part)
    return path


def _schema_message(error, path: str) -> str:
    field = path.rpartition(".")[2]
    if error["type"] == "extra_forbidden":
        if field.lower() in {"password", "credentials", "secret", "temporary_password"}:
            return (
                "Templates must not contain credentials. New users set their own password at "
                "first sign-in"
            )
        return f"Unknown field {field!r}"
    if error["type"] == "missing":
        return f"{field!r} is required"
    if error["type"] == "string_pattern_mismatch":
        return _FORMATS.get(field, "Contains characters that aren't allowed here")
    return error["msg"]


_FORMATS = {
    "email": "Not a valid email address",
    "object": "Must look like 'type:id', without spaces, '#' or '*'",
    "user": "Must look like 'type:id', 'type:*' or 'type:id#relation'",
    "username": "Usernames can't contain spaces or any of : # * / \\ < > \"",
}


# These two read the plain document rather than a `TenantTemplate`, so they
# still run when some field elsewhere is wrong. Values of the wrong type are
# skipped: the schema reports those.


def _entries(data: dict[str, Any], section: str) -> list[tuple[str, dict[str, Any]]]:
    """`(path, entry)` for each well-formed entry of a section."""
    rows = data.get(section)
    if not isinstance(rows, list):
        return []
    return [(f"{section}[{i}]", row) for i, row in enumerate(rows) if isinstance(row, dict)]


def _values(entries: list[tuple[str, dict[str, Any]]], key: str) -> list[tuple[str, str]]:
    """`(path, text)` of `key` in each entry that has it."""
    return [(f"{p}.{key}", e[key].strip()) for p, e in entries if isinstance(e.get(key), str)]


def _names(path: str, entry: dict[str, Any], key: str) -> list[tuple[str, str]]:
    """`(path, name)` for each item of an entry's list of names."""
    names = entry.get(key)
    if not isinstance(names, list):
        return []
    return [(f"{path}.{key}[{i}]", n.strip()) for i, n in enumerate(names) if isinstance(n, str)]


def _check_duplicates(data: dict[str, Any], log: IssueLog) -> None:
    def unique(values: list[tuple[str, str]], what: str) -> None:
        first: dict[str, str] = {}
        for path, value in values:
            # Keycloak compares usernames and emails case-insensitively;
            # names differing only in case are treated as a typo everywhere.
            other = first.setdefault(value.lower(), path)
            if other != path:
                log.error("duplicate", f"Duplicate {what} {value!r} (also at {other})", path)

    users, groups = _entries(data, "users"), _entries(data, "groups")
    unique(_values(users, "username"), "username")
    unique(_values(users, "email"), "email")
    unique(_values(users, "id"), "user id")
    unique(_values(groups, "name"), "group")
    unique(_values(_entries(data, "roles"), "name"), "role")
    unique(_values(_entries(data, "operators"), "subject"), "operator")
    for path, user in users:
        for key in ("groups", "roles"):
            unique(_names(path, user, key), f"entry in {key}")
    for path, group in groups:
        unique(_names(path, group, "roles"), "role")


def _check_references(data: dict[str, Any], log: IssueLog) -> None:
    users, groups = _entries(data, "users"), _entries(data, "groups")
    declared = {
        section: {name for _, name in _values(_entries(data, section), "name")}
        for section in ("groups", "roles")
    }

    def known(path: str, entry: dict[str, Any], section: str) -> None:
        for name_path, name in _names(path, entry, section):
            if name not in declared[section]:
                log.error("unknown_reference", f"{name!r} is not declared in {section}", name_path)

    for path, user in users:
        known(path, user, "groups")
        known(path, user, "roles")
    for path, username in _values(users, "username"):
        if username.lower().startswith("service-account-"):
            log.error("reserved", "'service-account-' usernames belong to Keycloak clients", path)
    for path, group in groups:
        known(path, group, "roles")


# ----------------------------------------------------------------------
# Tuples
# ----------------------------------------------------------------------


def expand_tuples(template: TenantTemplate, log: IssueLog) -> list[TemplateTuple]:
    """Every tuple the template asks for, without repeats.

    - A group or role with an `openfga` binding gives each holder a tuple
      on the bound object.
    - A role's permissions go to the bound object's userset
      (`team:x#member`) if it has a binding, else to each holder.
    - `relationships` are taken as written.
    """
    no_ids: dict[str, str] = {}
    unique: dict[tuple[str, str, str], TemplateTuple] = {}
    for item in _raw_tuples(template):
        key = item.key(no_ids)
        key = (key[0].lower() if key[0].startswith("user:") else key[0], *key[1:])
        other = unique.setdefault(key, item)
        if other is item:
            if len(unique) > MAX_TUPLES:
                log.error(
                    "too_large",
                    f"The template expands to more than {MAX_TUPLES} relationships. Bind large "
                    "roles or groups to an OpenFGA object instead",
                )
                return []
        elif other.condition != item.condition:
            log.error(
                "duplicate",
                f"Same relationship as {log.locate(other.path)}, with a different condition",
                item.path,
            )
        elif item.path.startswith("relationships"):
            first = log.locate(other.path)
            log.warn("duplicate", f"Same relationship as {first}; written once", item.path)
    return list(unique.values())


def _raw_tuples(template: TenantTemplate) -> Iterator[TemplateTuple]:
    for i, group in enumerate(template.groups):
        if group.openfga:
            for user in template.users:
                if group.name in user.groups:
                    yield _bound(user, group.openfga, f"groups[{i}].openfga")
    for i, role in enumerate(template.roles):
        holders = [u for u in template.users if role.name in template.effective_roles(u)]
        if role.openfga:
            for user in holders:
                yield _bound(user, role.openfga, f"roles[{i}].openfga")
        subjects = (
            [f"{role.openfga.object}#{role.openfga.relation}"]
            if role.openfga
            else [f"user:{u.username}" for u in holders]
        )
        for j, permission in enumerate(role.permissions):
            for subject in subjects:
                path = f"roles[{i}].permissions[{j}]"
                yield TemplateTuple(subject, permission.relation, permission.object, None, path)
    for i, rel in enumerate(template.relationships):
        yield TemplateTuple(
            rel.user, rel.relation, rel.object, rel.condition, f"relationships[{i}]"
        )


def _bound(user: UserEntry, binding: FgaBinding, path: str) -> TemplateTuple:
    return TemplateTuple(f"user:{user.username}", binding.relation, binding.object, None, path)


# ----------------------------------------------------------------------
# Starter template
# ----------------------------------------------------------------------


def starter_template(model: dict[str, Any]) -> dict[str, Any]:
    """A small, valid example built from the deployment's own model."""
    assignable = [
        (type_def["type"], relation)
        for type_def in model["type_definitions"]
        for relation in type_def.get("relations") or {}
        if "user" in allowed_subjects(model, type_def["type"], relation)
    ]
    template: dict[str, Any] = {
        "version": "1",
        "tenant": {"id": "acme-corp", "if_exists": "fail"},
        "users": [
            {
                "username": "jane.doe",
                "email": "jane.doe@example.com",
                "first_name": "Jane",
                "last_name": "Doe",
                "groups": ["engineering"],
            }
        ],
        "groups": [{"name": "engineering", "roles": ["member"]}],
        "roles": [{"name": "member", "description": "Everyone at the tenant", "permissions": []}],
        "relationships": [],
        "operators": [],
        "checks": [],
    }
    if assignable:
        type_name, relation = assignable[-1]
        grant = {"relation": relation, "object": f"{type_name}:example"}
        template["roles"][0]["permissions"] = [grant]
        template["checks"] = [{"user": "user:jane.doe", **grant, "allowed": True}]
    if len(assignable) > 1:
        type_name, relation = assignable[0]
        template["relationships"] = [
            {"user": "user:jane.doe", "relation": relation, "object": f"{type_name}:example"}
        ]
    return template


def render_json(model: dict[str, Any]) -> str:
    return json.dumps(starter_template(model), indent=2) + "\n"


def render_yaml(model: dict[str, Any]) -> str:
    """The starter template with a comment on every section and the
    model's own types, relations and conditions listed."""
    template = starter_template(model)
    parts = [_comment(_INTRO)]
    for section, value in template.items():
        help_text = _SECTION_HELP.get(section, "")
        if section == "relationships":
            help_text = help_text.rstrip() + "\n" + "\n".join(_model_lines(model))
        body = yaml.safe_dump({section: value}, sort_keys=False, allow_unicode=True)
        parts.append((_comment(help_text) if help_text else "") + body)
    return "\n".join(parts)


def _comment(text: str) -> str:
    return "".join(f"# {line}".rstrip() + "\n" for line in text.strip().splitlines())


def _model_lines(model: dict[str, Any]) -> list[str]:
    lines = ["", "This deployment's model accepts these relationships:"]
    for type_def in model["type_definitions"]:
        for relation in type_def.get("relations") or {}:
            subjects = allowed_subjects(model, type_def["type"], relation)
            if subjects:
                lines.append(f"  {type_def['type']}:<id>  {relation}  <- {', '.join(subjects)}")
    if len(lines) == 2:
        lines.append("  (none: no ResourceModel is registered)")
    for name, condition in (model.get("conditions") or {}).items():
        parameters = ", ".join(condition.get("parameters") or {})
        lines.append(f"  condition {name}({parameters}): {condition['expression']}")
    return lines


_INTRO = """
Tenant onboarding template.

Edit it, then upload it on the panel's Onboarding screen (or POST it to
/api/v1/onboarding/preview). Nothing is written until you confirm the
preview. Delete any section you don't need; only version and tenant are
required. Never put passwords in this file.
"""

_SECTION_HELP = {
    "tenant": """
if_exists: "fail" stops if the tenant exists; "merge" adds whatever is
missing to it. Neither ever removes or changes existing access.
""",
    "users": """
Accounts, matched by username. An existing Keycloak user is linked, never
modified; a new one gets no password and must set one at first sign-in.
Set `id` to the user's token `sub` if another identity provider is used.
""",
    "groups": """
Created in Keycloak as /<tenant>/<name>. Add
  openfga: {object: "team:engineering", relation: member}
to also write each member to an OpenFGA object.
""",
    "roles": """
Created in Keycloak as the realm role <tenant>:<name>. `permissions` are
OpenFGA relationships given to everyone who holds the role in this file,
directly or through a group. With an `openfga` binding (as for groups)
they go to that object's userset instead, so later holders get them too.
""",
    "relationships": """
OpenFGA relationships. `user:<username>` means the user declared above.
A subject may also be `team:x#member` or `user:*` (everyone). Attach a
policy from the model with
  condition: {name: <condition>, context: {<parameter>: <value>}}
""",
    "operators": """
Who may administer this tenant in the control plane, e.g.
  - {subject: jane.doe, role: admin}
Roles: owner, admin, operator, auditor, viewer.
""",
    "checks": """
Access that must be allowed (or, with allowed: false, denied) once
everything is in place. If one doesn't hold, the onboarding is undone.
""",
}
