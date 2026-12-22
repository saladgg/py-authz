"""Problems found in a template, in a shape the panel can list."""

import re
from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["error", "warning"]

#: Issues returned per preview. A template with more has one root cause.
MAX_ISSUES = 200


@dataclass(frozen=True)
class Issue:
    severity: Severity
    #: Stable, machine-readable (`duplicate`, `unknown_reference`, ...).
    code: str
    message: str
    #: Where in the template, e.g. `users[2].email`.
    path: str = ""
    line: int | None = None


@dataclass
class IssueLog:
    """Collects issues, filling in line numbers from the parsed document."""

    lines: dict[str, int] = field(default_factory=dict)
    items: list[Issue] = field(default_factory=list)
    #: Section -> the original index of each entry still in it, for a
    #: section malformed entries were dropped from.
    kept: dict[str, list[int]] = field(default_factory=dict)

    def error(self, code: str, message: str, path: str = "") -> None:
        self._add("error", code, message, path)

    def warn(self, code: str, message: str, path: str = "") -> None:
        self._add("warning", code, message, path)

    @property
    def has_errors(self) -> bool:
        return any(i.severity == "error" for i in self.items)

    def sorted(self) -> list[Issue]:
        """Errors first, then by position in the file."""
        ranked = sorted(self.items, key=lambda i: (i.severity != "error", i.line or 0))
        return ranked[:MAX_ISSUES]

    def _add(self, severity: Severity, code: str, message: str, path: str) -> None:
        path = self.locate(path)
        self.items.append(Issue(severity, code, message, path, self._line(path)))

    def locate(self, path: str) -> str:
        """`path` as it is in the uploaded document."""
        match = re.match(r"(\w+)\[(\d+)\]", path)
        if match is None or match[1] not in self.kept:
            return path
        return f"{match[1]}[{self.kept[match[1]][int(match[2])]}]{path[match.end() :]}"

    def _line(self, path: str) -> int | None:
        """The line of `path`, or of its closest parent in the document (a
        missing field has no line of its own)."""
        while path:
            if path in self.lines:
                return self.lines[path]
            path = path[: max(path.rfind("."), path.rfind("["), 0)]
        return None
