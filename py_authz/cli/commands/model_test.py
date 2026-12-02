"""
`py-authz test` (DX3-21): run OpenFGA model-test files (the YAML format
`fga model test` reads) against py-authz models.

Backends:
    - a real OpenFGA (`--api-url` / `FGA_API_URL`): one ephemeral store per
      test, full fidelity including conditions;
    - otherwise the in-memory testkit, evaluating the `--module` models —
      no server needed, but no conditions.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from py_authz.core.exceptions import AuthzError, ConfigurationError


@dataclass
class AssertionResult:
    test: str
    kind: str
    query: str
    expected: Any
    actual: Any = None
    error: str | None = None

    @property
    def passed(self) -> bool:
        return self.error is None and self.actual == self.expected


@dataclass
class SuiteResult:
    file: str
    backend: str
    results: list[AssertionResult] = field(default_factory=list)

    @property
    def failed(self) -> list[AssertionResult]:
        return [r for r in self.results if not r.passed]


# ----------------------------------------------------------------------
# Loading
# ----------------------------------------------------------------------


def _load_file(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return json.loads(text)
    try:
        import yaml
    except ImportError as exc:
        raise ConfigurationError(
            "YAML test files need PyYAML: pip install 'py-authz[cli]' (or use .json)"
        ) from exc
    return yaml.safe_load(text)


def _tuples(section: dict, base: Path) -> list[dict]:
    tuples = list(section.get("tuples") or [])
    files = section.get("tuple_files") or []
    if section.get("tuple_file"):
        files = [section["tuple_file"], *files]
    for name in files:
        loaded = _load_file(base / name) or []
        if not isinstance(loaded, list):
            raise ConfigurationError(f"{name}: a tuple file must hold a list of tuples")
        tuples.extend(loaded)
    for t in tuples:
        if not {"user", "relation", "object"} <= set(t):
            raise ConfigurationError(f"Tuple needs user, relation and object: {t}")
    return tuples


def _explicit_model(spec: dict, base: Path) -> dict | None:
    if spec.get("model") is not None:
        model = spec["model"]
        if isinstance(model, str):
            try:
                return json.loads(model)
            except ValueError as exc:
                raise ConfigurationError(
                    "Inline DSL models aren't supported: py-authz renders DSL but doesn't "
                    "parse it. Use a JSON model (`fga model transform`) or --module."
                ) from exc
        return model
    if spec.get("model_file"):
        path = base / spec["model_file"]
        if path.suffix != ".json":
            raise ConfigurationError(
                f"{spec['model_file']}: only JSON model files are supported; convert DSL with "
                "`fga model transform --input-format fga` or drop model_file and use --module"
            )
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def _uses_conditions(spec: dict, base: Path) -> bool:
    tests = spec.get("tests") or []
    sections = [spec, *tests]
    if any("condition" in t for s in sections for t in _tuples(s, base)):
        return True
    queries = [
        q for t in tests for k in ("check", "list_objects", "list_users") for q in t.get(k) or []
    ]
    return any(q.get("context") for q in queries)


# ----------------------------------------------------------------------
# Backends
# ----------------------------------------------------------------------


class _TestkitBackend:
    name = "testkit"

    def __init__(self, registry):
        self.registry = registry

    async def open(self, model: dict | None, tuples: list[dict]):
        from py_authz.testkit import InMemoryFGAClient

        client = InMemoryFGAClient(model_registry=self.registry, strict=True)
        await client.write_tuples(tuples)
        return client

    async def close(self, client) -> None:
        return None


class _OpenFGABackend:
    name = "openfga"

    def __init__(self, connection):
        self.connection = connection

    async def open(self, model: dict | None, tuples: list[dict]):
        root = self.connection.client()
        store_id = await root.create_store(f"py-authz-test-{uuid.uuid4().hex[:12]}")
        client = self.connection.client(store_id)
        try:
            written = await client.write_authorization_model(model)
            client.model_id = written["authorization_model_id"]
            if tuples:
                await client.write_tuples(tuples)
        except BaseException:
            await root.delete_store(store_id)
            raise
        return client

    async def close(self, client) -> None:
        await self.connection.client().delete_store(client.store_id)


# ----------------------------------------------------------------------
# Running
# ----------------------------------------------------------------------


def _as_list(entry: dict, single: str, plural: str) -> list:
    if plural in entry:
        return list(entry[plural])
    return [entry[single]]


def _filter_spec(f: dict) -> str:
    return f"{f['type']}#{f['relation']}" if f.get("relation") else f["type"]


async def _run_test(client, name: str, test: dict, out: list[AssertionResult]) -> None:
    async def record(kind: str, query: str, expected, call) -> None:
        result = AssertionResult(test=name, kind=kind, query=query, expected=expected)
        try:
            result.actual = await call()
        except AuthzError as exc:
            result.error = str(exc)
        out.append(result)

    for entry in test.get("check") or []:
        for user in _as_list(entry, "user", "users"):
            for obj in _as_list(entry, "object", "objects"):
                for relation, expected in (entry.get("assertions") or {}).items():
                    kwargs = {"context": entry["context"]} if entry.get("context") else {}

                    async def call(u=user, r=relation, o=obj, kw=kwargs):
                        return await client.check(u, r, o, **kw)

                    await record("check", f"{user} {relation} {obj}", bool(expected), call)

    for entry in test.get("list_objects") or []:
        for relation, expected in (entry.get("assertions") or {}).items():
            kwargs = {"context": entry["context"]} if entry.get("context") else {}

            async def call_lo(r=relation, kw=kwargs, e=entry):
                return sorted(await client.list_objects(e["user"], r, e["type"], **kw))

            await record(
                "list_objects",
                f"{entry['user']} {relation} {entry['type']}:*",
                sorted(expected or []),
                call_lo,
            )

    for entry in test.get("list_users") or []:
        filters = [_filter_spec(f) for f in entry.get("user_filter") or []]
        for relation, expected in (entry.get("assertions") or {}).items():
            if "excluded_users" in (expected or {}):
                raise ConfigurationError("list_users excluded_users assertions aren't supported")
            kwargs = {"context": entry["context"]} if entry.get("context") else {}

            async def call_lu(r=relation, kw=kwargs, e=entry, f=filters):
                return sorted(await client.list_users(e["object"], r, f, **kw))

            await record(
                "list_users",
                f"{relation} on {entry['object']} ({', '.join(filters)})",
                sorted((expected or {}).get("users") or []),
                call_lu,
            )


async def run_suite(path: Path, backend) -> SuiteResult:
    """Run one test file on `backend` and return every assertion's result."""
    spec = _load_file(path) or {}
    base = path.parent
    model = _explicit_model(spec, base)
    if backend.name == "testkit":
        if model is not None:
            raise ConfigurationError(
                f"{path}: the testkit evaluates --module models, not a model in the file; "
                "set --api-url (or FGA_API_URL) to test that model on a real OpenFGA"
            )
        if _uses_conditions(spec, base):
            raise ConfigurationError(
                f"{path}: uses conditions or context, which the testkit can't evaluate; "
                "set --api-url (or FGA_API_URL) to run it on a real OpenFGA"
            )
    elif model is None:
        from py_authz.modeling.generator import generate_model

        model = generate_model()

    shared = _tuples(spec, base)
    suite = SuiteResult(file=str(path), backend=backend.name)
    for index, test in enumerate(spec.get("tests") or []):
        name = test.get("name") or f"test {index + 1}"
        client = await backend.open(model, shared + _tuples(test, base))
        try:
            await _run_test(client, name, test, suite.results)
        finally:
            await backend.close(client)
    return suite


async def test_command(
    files: list[str],
    *,
    api_url: str | None = None,
    testkit: bool = False,
    verbose: bool = False,
    json_output: bool = False,
) -> int:
    """Run every file; returns the exit code (1 if any assertion failed)."""
    from py_authz.cli.config import get_env

    api_url = None if testkit else (api_url or get_env("FGA_API_URL"))
    suites: list[SuiteResult] = []
    if api_url:
        from py_authz.clients.openfga import OpenFGAConnection
        from py_authz.clients.openfga_auth import OpenFGACredentials

        async with OpenFGAConnection(
            api_url, auth=OpenFGACredentials.from_env("FGA_").build_auth()
        ) as connection:
            backend: Any = _OpenFGABackend(connection)
            for name in files:
                suites.append(await run_suite(Path(name), backend))
    else:
        from py_authz.modeling.registry import registry

        backend = _TestkitBackend(registry)
        for name in files:
            suites.append(await run_suite(Path(name), backend))

    total = sum(len(s.results) for s in suites)
    failed = sum(len(s.failed) for s in suites)
    if json_output:
        print(
            json.dumps(
                {
                    "passed": total - failed,
                    "failed": failed,
                    "suites": [
                        {
                            "file": s.file,
                            "backend": s.backend,
                            "results": [{**asdict(r), "passed": r.passed} for r in s.results],
                        }
                        for s in suites
                    ],
                }
            )
        )
    else:
        for s in suites:
            for r in s.results:
                if r.passed and not verbose:
                    continue
                status = "PASS" if r.passed else "FAIL"
                detail = (
                    f"error: {r.error}" if r.error else f"expected {r.expected!r}, got {r.actual!r}"
                )
                line = f"{status} {s.file} [{r.test}] {r.kind} {r.query}"
                print(line if r.passed else f"{line}: {detail}")
        backends = ", ".join(sorted({s.backend for s in suites})) or "none"
        print(f"{total - failed} passed, {failed} failed ({backends})")
    return 1 if failed else 0
