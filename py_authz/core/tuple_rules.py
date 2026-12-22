"""
Check a relationship tuple against an authorization model without a
server (CP-20).

OpenFGA rejects a tuple the model doesn't allow with a 400 at write time,
one tuple at a time and in its own vocabulary. `tuple_rejection()` applies
the same rules to the model JSON (from `generate_model()` or
`OpenFGAClient.get_latest_model()`), so a bulk import can report every bad
tuple up front and say what would have been accepted.
"""

from typing import Any


def split_object(value: str) -> tuple[str, str]:
    """`"document:a:b"` -> `("document", "a:b")`."""
    type_name, _, object_id = value.partition(":")
    return type_name, object_id


def relation_rejection(model: dict[str, Any], relation: str, object: str) -> str | None:
    """Why `relation` can't be queried on `object`, or `None` if it can."""
    types = {t["type"]: t for t in model.get("type_definitions", [])}
    type_name, _ = split_object(object)
    if type_name not in types:
        return f"type {type_name!r} is not in the authorization model (types: {_join(types)})"
    relations = types[type_name].get("relations") or {}
    if relation not in relations:
        return f"type {type_name!r} has no relation {relation!r} (relations: {_join(relations)})"
    return None


def allowed_subjects(model: dict[str, Any], type_name: str, relation: str) -> list[str]:
    """The subject forms that may hold `type_name#relation` directly, as
    written in `Relation(subjects=[...])`: `user`, `user:*`,
    `team#member`, `user with non_expired`."""
    for type_def in model.get("type_definitions", []):
        if type_def["type"] == type_name:
            metadata = ((type_def.get("metadata") or {}).get("relations") or {}).get(relation) or {}
            return [_form(entry) for entry in metadata.get("directly_related_user_types") or []]
    return []


def tuple_rejection(
    model: dict[str, Any],
    *,
    user: str,
    relation: str,
    object: str,
    condition: str | None = None,
    condition_context: dict[str, Any] | None = None,
) -> str | None:
    """Why OpenFGA would refuse to store this tuple, or `None` if it
    wouldn't. Condition *values* aren't type-checked, only their names."""
    problem = relation_rejection(model, relation, object)
    if problem:
        return problem

    type_name, _ = split_object(object)
    allowed = allowed_subjects(model, type_name, relation)
    if not allowed:
        return (
            f"{type_name}#{relation} is computed from other relations and can't be "
            "assigned directly"
        )

    subject_type, subject_id = split_object(user)
    if subject_id == "*":
        form = f"{subject_type}:*"
    elif "#" in subject_id:
        form = f"{subject_type}#{subject_id.rpartition('#')[2]}"
    else:
        form = subject_type
    if condition:
        form = f"{form} with {condition}"
    if form not in allowed:
        return f"{type_name}#{relation} doesn't accept {form!r} (accepts: {_join(allowed)})"

    if condition:
        parameters = ((model.get("conditions") or {}).get(condition) or {}).get("parameters") or {}
        unknown = sorted(set(condition_context or {}) - set(parameters))
        if unknown:
            return (
                f"condition {condition!r} has no parameter {_join(unknown)} "
                f"(parameters: {_join(parameters)})"
            )
    return None


def _form(entry: dict[str, Any]) -> str:
    form = entry["type"]
    if entry.get("wildcard") is not None:
        form += ":*"
    elif entry.get("relation"):
        form += f"#{entry['relation']}"
    return f"{form} with {entry['condition']}" if entry.get("condition") else form


def _join(names) -> str:
    return ", ".join(sorted(names)) or "none"
