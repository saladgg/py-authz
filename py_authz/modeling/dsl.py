"""
Render an OpenFGA authorization model (schema 1.1 JSON) as DSL (DX3-21).

    py-authz generate-model --module myapp.authz.models --format dsl

The DSL is what OpenFGA's docs, Playground and `fga` CLI show, so it's the
easiest form to review a generated model in. This is a renderer only:
converting DSL back to JSON is the `fga` CLI's job (`fga model transform`).
"""

from __future__ import annotations

from typing import Any

from py_authz.core.exceptions import ModelValidationError

_INDENT = "  "


def to_dsl(model: dict[str, Any]) -> str:
    """Return `model` as OpenFGA DSL text (ending in a newline)."""
    lines = ["model", f"{_INDENT}schema {model.get('schema_version', '1.1')}"]
    for type_def in model.get("type_definitions", []):
        lines.append("")
        lines.extend(_type_lines(type_def))
    for name, condition in (model.get("conditions") or {}).items():
        lines.append("")
        lines.extend(_condition_lines(name, condition))
    return "\n".join(lines) + "\n"


def _type_lines(type_def: dict[str, Any]) -> list[str]:
    lines = [f"type {type_def['type']}"]
    relations = type_def.get("relations") or {}
    if not relations:
        return lines
    metadata = (type_def.get("metadata") or {}).get("relations") or {}
    lines.append(f"{_INDENT}relations")
    for name, rewrite in relations.items():
        direct = (metadata.get(name) or {}).get("directly_related_user_types") or []
        lines.append(f"{_INDENT * 2}define {name}: {_rewrite(rewrite, direct, top=True)}")
    return lines


def _subject(entry: dict[str, Any]) -> str:
    text = entry["type"]
    if "wildcard" in entry:
        text += ":*"
    elif entry.get("relation"):
        text += f"#{entry['relation']}"
    if entry.get("condition"):
        text += f" with {entry['condition']}"
    return text


_OPERATORS = {"union": " or ", "intersection": " and "}


def _rewrite(rewrite: dict[str, Any], direct: list[dict], *, top: bool = False) -> str:
    """One userset rewrite. Composite children of a composite parent are
    parenthesised, so precedence never depends on the reader."""
    if "this" in rewrite:
        return "[" + ", ".join(_subject(e) for e in direct) + "]"
    if "computedUserset" in rewrite:
        return rewrite["computedUserset"]["relation"]
    if "tupleToUserset" in rewrite:
        ttu = rewrite["tupleToUserset"]
        return f"{ttu['computedUserset']['relation']} from {ttu['tupleset']['relation']}"
    for key, operator in _OPERATORS.items():
        if key in rewrite:
            children = rewrite[key].get("child") or []
            text = operator.join(_rewrite(c, direct) for c in children)
            return text if top else f"({text})"
    if "difference" in rewrite:
        diff = rewrite["difference"]
        text = f"{_rewrite(diff['base'], direct)} but not {_rewrite(diff['subtract'], direct)}"
        return text if top else f"({text})"
    raise ModelValidationError(f"Unsupported userset rewrite for DSL output: {sorted(rewrite)}")


def _type_name(spec: dict[str, Any]) -> str:
    name = spec.get("type_name", "")
    base = name.removeprefix("TYPE_NAME_").lower()
    generics = spec.get("generic_types") or []
    if generics:
        base += "<" + ", ".join(_type_name(g) for g in generics) + ">"
    return base


def _condition_lines(name: str, condition: dict[str, Any]) -> list[str]:
    params = ", ".join(
        f"{param}: {_type_name(spec)}"
        for param, spec in (condition.get("parameters") or {}).items()
    )
    expression = condition.get("expression", "").strip()
    return [f"condition {condition.get('name', name)}({params}) {{", f"{_INDENT}{expression}", "}"]
