"""
Read an uploaded template: untrusted YAML or JSON text to plain data.

Stricter than `yaml.safe_load`, because the input decides who gets access:

- a repeated key is an error (YAML would silently keep the last one);
- anchors and aliases are refused (exponential expansion, and a grant
  that isn't visible where it applies);
- scalars stay text unless quoted meaning is needed, so a username `no`
  or `0712345677` isn't turned into `False` or an octal number;
- size and nesting are bounded.

JSON is read by the same parser (it's a YAML subset), so both formats
report line numbers.
"""

from typing import Any

import yaml

from py_authz.control_plane.onboarding.issues import IssueLog

MAX_TEMPLATE_CHARS = 512 * 1024
MAX_DEPTH = 12

#: Values under this key keep their YAML types (condition contexts take
#: numbers and booleans); everywhere else the schema decides the type.
_TYPED_KEY = "context"

_NULLS = frozenset({"", "~", "null", "Null", "NULL"})


def parse_document(text: str) -> tuple[dict[str, Any] | None, IssueLog]:
    """The document's data (`None` if unusable) and its problems."""
    log = IssueLog()
    if len(text) > MAX_TEMPLATE_CHARS:
        log.error("too_large", f"Template is larger than {MAX_TEMPLATE_CHARS // 1024} KiB")
        return None, log
    if text.lstrip("\ufeff \t\r\n").startswith("{"):
        # Tabs may indent JSON but not YAML; a raw tab can't occur inside a
        # JSON string, so this changes layout only.
        text = text.replace("\t", "  ")

    try:
        if not _scan(text, log):
            return None, log
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        data = _Builder(log).build(node, "") if node is not None else None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        problem = getattr(exc, "problem", None) or "not valid YAML or JSON"
        if mark is not None:
            log.lines["$"] = mark.line + 1
        log.error("syntax", f"Can't read the template: {problem}", "$")
        return None, log
    if not isinstance(data, dict):
        log.error("syntax", "The template must be a mapping with `version`, `tenant`, ...")
        return None, log
    return data, log


def _scan(text: str, log: IssueLog) -> bool:
    """Reject what must never reach the (recursive) composer."""
    depth = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            log.lines["$"] = event.start_mark.line + 1
            log.error("alias", "YAML anchors and aliases aren't allowed in a template", "$")
            return False
        if isinstance(event, yaml.CollectionStartEvent):
            depth += 1
            if depth > MAX_DEPTH:
                log.lines["$"] = event.start_mark.line + 1
                log.error("too_deep", f"Nested more than {MAX_DEPTH} levels deep", "$")
                return False
        elif isinstance(event, yaml.CollectionEndEvent):
            depth -= 1
    return True


class _Builder:
    def __init__(self, log: IssueLog):
        self._log = log
        self._scalars = yaml.constructor.SafeConstructor()

    def build(self, node: yaml.Node, path: str, *, typed: bool = False) -> Any:
        self._log.lines.setdefault(path, node.start_mark.line + 1)
        if isinstance(node, yaml.MappingNode):
            return self._mapping(node, path, typed)
        if isinstance(node, yaml.SequenceNode):
            return [
                self.build(item, f"{path}[{index}]", typed=typed)
                for index, item in enumerate(node.value)
            ]
        assert isinstance(node, yaml.ScalarNode)  # noqa: S101 — the only other node type
        return self._scalar(node, path, typed)

    def _mapping(self, node: yaml.MappingNode, path: str, typed: bool) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen: set[str] = set()
        for key_node, value_node in node.value:
            key = str(key_node.value) if isinstance(key_node, yaml.ScalarNode) else "?"
            child = f"{path}.{key}" if path else key
            self._log.lines[child] = key_node.start_mark.line + 1
            if key in seen:
                self._log.error("duplicate_key", f"{key!r} appears twice in this mapping", child)
                continue
            seen.add(key)
            value = self.build(value_node, child, typed=typed or key == _TYPED_KEY)
            # A key with nothing after it (`users:`) means "not given".
            if value is not None or typed:
                result[key] = value
        return result

    def _scalar(self, node: yaml.ScalarNode, path: str, typed: bool) -> Any:
        if node.style is None:
            if node.value in _NULLS:
                return None
            if typed and node.tag.endswith((":int", ":float", ":bool")):
                return self._scalars.construct_object(node)
        try:
            # Joins JSON's \\ud83d\\ude00 pairs; a lone half isn't text.
            return node.value.encode("utf-16", "surrogatepass").decode("utf-16")
        except UnicodeDecodeError:
            self._log.error("syntax", "Contains an invalid unicode escape", path)
            return ""
