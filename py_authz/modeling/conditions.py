"""
OpenFGA conditions for generated models (DX3-17).

    non_expired = Condition(
        "non_expired",
        "current_time < grant_time + grant_duration",
        {"current_time": "timestamp", "grant_time": "timestamp", "grant_duration": "duration"},
    )

    class Document(ResourceModel):
        type = "document"
        viewer = Relation("viewer", subjects=["user", non_expired.on("user")])

    await authz.grant(
        alice, "viewer", doc,
        condition=non_expired.ref(grant_time="2026-12-02T00:00:00Z", grant_duration="24h"),
    )
    await authz.can(alice, "viewer", doc, context={"current_time": now_iso})

The expression is CEL, passed to OpenFGA unchanged (it compiles it when
the model is uploaded).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from py_authz.core.exceptions import ModelValidationError

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SCALARS = frozenset(
    {"any", "bool", "string", "int", "uint", "double", "duration", "timestamp", "ipaddress"}
)
_GENERICS = frozenset({"list", "map"})

#: Separates a subject from its condition, as in the DSL: `user with c`.
WITH = " with "


def condition_name_valid(name: str) -> bool:
    return bool(_NAME.match(name))


def parameter_type(spec: str) -> dict[str, Any]:
    """`"list<string>"` -> OpenFGA's `{"type_name": ..., "generic_types": [...]}`."""
    text = spec.strip().lower()
    if "<" in text:
        outer, _, inner = text.partition("<")
        if outer not in _GENERICS or not text.endswith(">"):
            raise ModelValidationError(f"Invalid condition parameter type {spec!r}")
        return {
            "type_name": f"TYPE_NAME_{outer.upper()}",
            "generic_types": [parameter_type(inner[:-1])],
        }
    if text not in _SCALARS:
        raise ModelValidationError(
            f"Invalid condition parameter type {spec!r} "
            f"(one of {sorted(_SCALARS)}, list<T> or map<T>)"
        )
    return {"type_name": f"TYPE_NAME_{text.upper()}"}


@dataclass(frozen=True)
class ConditionRef:
    """A condition attached to one tuple: its name plus the tuple's own
    context (values fixed at grant time, e.g. `grant_time`)."""

    name: str
    context: Mapping[str, Any] | None = None

    def to_fga(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"name": self.name}
        if self.context:
            payload["context"] = dict(self.context)
        return payload


class Condition:
    """An OpenFGA condition declaration. See the module docstring."""

    def __init__(self, name: str, expression: str, parameters: Mapping[str, str] | None = None):
        if not condition_name_valid(name):
            raise ModelValidationError(f"Invalid condition name {name!r}")
        if not expression or not expression.strip():
            raise ModelValidationError(f"Condition {name!r} has an empty expression")
        self.name = name
        self.expression = expression.strip()
        self.parameters: dict[str, dict[str, Any]] = {}
        for param, spec in (parameters or {}).items():
            if not condition_name_valid(param):
                raise ModelValidationError(f"Condition {name!r}: invalid parameter name {param!r}")
            self.parameters[param] = parameter_type(spec)

    def to_openfga(self) -> dict[str, Any]:
        return {"name": self.name, "expression": self.expression, "parameters": self.parameters}

    def on(self, subject: str) -> ConditionalSubject:
        """`subjects=[cond.on("user")]` — "a user, when this condition holds"."""
        return ConditionalSubject(subject, self)

    def ref(self, **context: Any) -> ConditionRef:
        """The `condition=` value for `Authz.grant()`, with the tuple's context."""
        return ConditionRef(self.name, context or None)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Condition) and self.to_openfga() == other.to_openfga()

    def __hash__(self) -> int:
        return hash((self.name, self.expression))

    def __repr__(self) -> str:
        return f"<Condition {self.name}>"


class ConditionalSubject(str):
    """A `Relation(subjects=...)` entry equal to `"user with cond"` that
    also carries the `Condition`, so the generator can emit its definition."""

    condition: Condition

    def __new__(cls, subject: str, condition: Condition) -> ConditionalSubject:
        if WITH in subject:
            raise ModelValidationError(f"Subject {subject!r} already has a condition")
        value = super().__new__(cls, f"{subject}{WITH}{condition.name}")
        value.condition = condition
        return value
