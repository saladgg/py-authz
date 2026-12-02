"""DX3-21: `generate-model --format dsl`, `py-authz test`, `check` and `diff`."""

import json
import sys

import pytest

from py_authz.cli.commands import inspect as inspect_module
from py_authz.cli.commands import model_test
from py_authz.cli.commands.generate import generate_command
from py_authz.cli.commands.model_test import (
    AssertionResult,
    _OpenFGABackend,
    _TestkitBackend,
    run_suite,
)
from py_authz.cli.commands.model_test import (
    test_command as run_test_command,
)
from py_authz.core.exceptions import ConfigurationError, ModelValidationError
from py_authz.modeling.base import Relation, ResourceModel
from py_authz.modeling.dsl import to_dsl
from py_authz.modeling.registry import ResourceModelRegistry

# ----------------------------------------------------------------------
# DSL rendering
# ----------------------------------------------------------------------

FULL_MODEL = {
    "type_definitions": [
        {"type": "user"},
        {"type": "team", "relations": {"member": {"this": {}}}, "metadata": None},
        {
            "type": "doc",
            "relations": {
                "parent": {"this": {}},
                "owner": {"this": {}},
                "viewer": {
                    "union": {
                        "child": [
                            {"this": {}},
                            {"computedUserset": {"relation": "owner"}},
                            {
                                "tupleToUserset": {
                                    "tupleset": {"relation": "parent"},
                                    "computedUserset": {"relation": "viewer"},
                                }
                            },
                            {
                                "intersection": {
                                    "child": [
                                        {"computedUserset": {"relation": "owner"}},
                                        {"computedUserset": {"relation": "parent"}},
                                    ]
                                }
                            },
                            {
                                "difference": {
                                    "base": {"computedUserset": {"relation": "owner"}},
                                    "subtract": {"computedUserset": {"relation": "parent"}},
                                }
                            },
                        ]
                    }
                },
                "blocked": {
                    "difference": {
                        "base": {"this": {}},
                        "subtract": {"computedUserset": {"relation": "owner"}},
                    }
                },
            },
            "metadata": {
                "relations": {
                    "parent": {"directly_related_user_types": [{"type": "doc"}]},
                    "owner": {
                        "directly_related_user_types": [
                            {"type": "user", "condition": "non_expired"}
                        ]
                    },
                    "viewer": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "user", "wildcard": {}},
                            {"type": "team", "relation": "member"},
                        ]
                    },
                    "blocked": {"directly_related_user_types": [{"type": "user"}]},
                }
            },
        },
    ],
    "conditions": {
        "non_expired": {
            "name": "non_expired",
            "expression": " now < expires ",
            "parameters": {
                "now": {"type_name": "TYPE_NAME_TIMESTAMP"},
                "expires": {"type_name": "TYPE_NAME_TIMESTAMP"},
                "tags": {
                    "type_name": "TYPE_NAME_MAP",
                    "generic_types": [{"type_name": "TYPE_NAME_STRING"}],
                },
            },
        }
    },
}


def test_to_dsl_renders_every_construct():
    assert to_dsl(FULL_MODEL) == (
        "model\n"
        "  schema 1.1\n"
        "\n"
        "type user\n"
        "\n"
        "type team\n"
        "  relations\n"
        "    define member: []\n"
        "\n"
        "type doc\n"
        "  relations\n"
        "    define parent: [doc]\n"
        "    define owner: [user with non_expired]\n"
        "    define viewer: [user, user:*, team#member] or owner or viewer from parent"
        " or (owner and parent) or (owner but not parent)\n"
        "    define blocked: [user] but not owner\n"
        "\n"
        "condition non_expired(now: timestamp, expires: timestamp, tags: map<string>) {\n"
        "  now < expires\n"
        "}\n"
    )


def test_to_dsl_rejects_an_unknown_rewrite():
    model = {"type_definitions": [{"type": "doc", "relations": {"x": {"weird": {}}}}]}
    with pytest.raises(ModelValidationError, match="weird"):
        to_dsl(model)


def test_generate_command_dsl_format(tmp_path, capsys):
    generate_command(fmt="dsl")
    assert capsys.readouterr().out.startswith("model\n  schema 1.1\n")

    out = tmp_path / "model.fga"
    generate_command(output=str(out), fmt="dsl")
    assert out.read_text().startswith("model\n")


# ----------------------------------------------------------------------
# `py-authz test` — testkit backend
# ----------------------------------------------------------------------


class _Team(ResourceModel):
    type = "dx321_team"
    member = Relation("member")


class _Doc(ResourceModel):
    type = "dx321_doc"
    owner = Relation("owner")
    viewer = Relation("viewer", union=["owner"], subjects=["user", "dx321_team#member"])


@pytest.fixture
def reg():
    r = ResourceModelRegistry()
    r.register(_Team)
    r.register(_Doc)
    return r


def _write(path, data):
    path.write_text(json.dumps(data) if path.suffix == ".json" else _yaml(data))
    return path


def _yaml(data):
    import yaml

    return yaml.safe_dump(data)


SUITE = {
    "tuples": [{"user": "user:anne", "relation": "owner", "object": "dx321_doc:1"}],
    "tuple_file": "shared.yaml",
    "tests": [
        {
            "name": "owners and teams",
            "tuple_files": ["more.json"],
            "check": [
                {
                    "users": ["user:anne", "dx321_team:core#member"],
                    "object": "dx321_doc:1",
                    "assertions": {"viewer": True},
                },
                {
                    "user": "user:bob",
                    "objects": ["dx321_doc:1", "dx321_doc:2"],
                    "assertions": {"owner": False, "viewer": False},
                },
            ],
            "list_objects": [
                {
                    "user": "user:anne",
                    "type": "dx321_doc",
                    "assertions": {"viewer": ["dx321_doc:1"]},
                }
            ],
            "list_users": [
                {
                    "object": "dx321_doc:1",
                    "user_filter": [{"type": "user"}, {"type": "dx321_team", "relation": "member"}],
                    "assertions": {"viewer": {"users": ["user:anne", "dx321_team:core#member"]}},
                }
            ],
        },
        {"check": [{"user": "user:anne", "object": "dx321_doc:1", "assertions": {"owner": False}}]},
        {"check": [{"user": "user:anne", "object": "dx321_doc:1", "assertions": {"nope": True}}]},
    ],
}


@pytest.fixture
def suite_file(tmp_path):
    _write(tmp_path / "shared.yaml", [])
    _write(
        tmp_path / "more.json",
        [{"user": "dx321_team:core#member", "relation": "viewer", "object": "dx321_doc:1"}],
    )
    return _write(tmp_path / "doc.fga.yaml", SUITE)


async def test_testkit_suite_reports_passes_failures_and_errors(suite_file, reg):
    suite = await run_suite(suite_file, _TestkitBackend(reg))

    assert suite.backend == "testkit"
    assert len(suite.results) == 10
    failed = suite.failed
    assert [(r.test, r.kind) for r in failed] == [("test 2", "check"), ("test 3", "check")]
    assert failed[0].actual is True and failed[0].expected is False
    assert "nope" in failed[1].error


async def test_command_text_output_and_exit_code(suite_file, reg, monkeypatch, capsys):
    monkeypatch.setattr(sys.modules["py_authz.modeling.registry"], "registry", reg)
    monkeypatch.setenv("FGA_API_URL", "http://ignored")

    code = await run_test_command([str(suite_file)], testkit=True)
    out = capsys.readouterr().out
    assert code == 1
    assert "PASS" not in out
    assert "FAIL" in out and "expected False, got True" in out and "error:" in out
    assert out.strip().endswith("8 passed, 2 failed (testkit)")

    await run_test_command([str(suite_file)], testkit=True, verbose=True)
    assert "PASS" in capsys.readouterr().out

    await run_test_command([str(suite_file)], testkit=True, json_output=True)
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] == 8 and report["failed"] == 2
    assert report["suites"][0]["results"][0]["passed"] is True


async def test_command_all_pass_and_no_files(tmp_path, reg, monkeypatch, capsys):
    monkeypatch.setattr(sys.modules["py_authz.modeling.registry"], "registry", reg)
    monkeypatch.delenv("FGA_API_URL", raising=False)
    path = _write(
        tmp_path / "ok.json",
        {"tests": [{"check": [{"user": "user:a", "object": "dx321_doc:1", "assertions": {}}]}]},
    )
    assert await run_test_command([str(path)]) == 0
    assert await run_test_command([]) == 0
    assert capsys.readouterr().out.strip().endswith("0 passed, 0 failed (none)")


async def test_empty_file_runs_nothing(tmp_path, reg):
    path = tmp_path / "empty.yaml"
    path.write_text("")
    assert (await run_suite(path, _TestkitBackend(reg))).results == []


@pytest.mark.parametrize(
    "spec, match",
    [
        ({"model": {"type_definitions": []}}, "evaluates --module models"),
        (
            {
                "tests": [
                    {"tuples": [{"user": "u", "relation": "r", "object": "o", "condition": {}}]}
                ]
            },
            "conditions",
        ),
        ({"tests": [{"check": [{"user": "u", "object": "o", "context": {"x": 1}}]}]}, "conditions"),
        ({"tuples": [{"user": "u", "relation": "r"}]}, "needs user, relation and object"),
        ({"tuple_file": "bad.json"}, "must hold a list"),
        (
            {
                "tests": [
                    {
                        "list_users": [
                            {
                                "object": "dx321_doc:1",
                                "assertions": {"viewer": {"excluded_users": ["user:x"]}},
                            }
                        ]
                    }
                ]
            },
            "excluded_users",
        ),
    ],
)
async def test_testkit_rejects_unsupported_files(tmp_path, reg, spec, match):
    _write(tmp_path / "bad.json", {"not": "a list"})
    path = _write(tmp_path / "t.json", spec)
    with pytest.raises(ConfigurationError, match=match):
        await run_suite(path, _TestkitBackend(reg))


async def test_yaml_needs_pyyaml(tmp_path, reg, monkeypatch):
    path = tmp_path / "t.yaml"
    path.write_text("tests: []")
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(ConfigurationError, match="PyYAML"):
        await run_suite(path, _TestkitBackend(reg))


def test_explicit_model_forms(tmp_path):
    explicit = model_test._explicit_model
    assert explicit({}, tmp_path) is None
    assert explicit({"model": {"a": 1}}, tmp_path) == {"a": 1}
    assert explicit({"model": '{"a": 2}'}, tmp_path) == {"a": 2}
    with pytest.raises(ConfigurationError, match="Inline DSL"):
        explicit({"model": "model\n  schema 1.1"}, tmp_path)
    (tmp_path / "m.json").write_text('{"a": 3}')
    assert explicit({"model_file": "m.json"}, tmp_path) == {"a": 3}
    with pytest.raises(ConfigurationError, match="only JSON model files"):
        explicit({"model_file": "m.fga"}, tmp_path)


def test_assertion_result_passed():
    assert AssertionResult("t", "check", "q", True, actual=True).passed
    assert not AssertionResult("t", "check", "q", True, actual=True, error="x").passed


# ----------------------------------------------------------------------
# `py-authz test` — OpenFGA backend (fake connection)
# ----------------------------------------------------------------------


class _FakeStoreClient:
    def __init__(self, conn, store_id=None, model_id=None):
        self.conn = conn
        self.store_id = store_id
        self.model_id = model_id

    async def create_store(self, name):
        self.conn.events.append(("create_store", name.startswith("py-authz-test-")))
        return "st1"

    async def delete_store(self, store_id):
        self.conn.events.append(("delete_store", store_id))

    async def write_authorization_model(self, model):
        if self.conn.fail_model:
            raise RuntimeError("bad model")
        self.conn.events.append(("model", sorted(model)))
        return {"authorization_model_id": "m1"}

    async def write_tuples(self, tuples):
        self.conn.events.append(("tuples", len(tuples)))

    async def check(self, user, relation, obj, **kwargs):
        self.conn.events.append(("check", kwargs))
        return True

    async def list_objects(self, user, relation, type, **kwargs):
        self.conn.events.append(("list_objects", kwargs))
        return ["b:2", "b:1"]

    async def list_users(self, obj, relation, filters, **kwargs):
        self.conn.events.append(("list_users", filters, kwargs))
        return ["user:z"]


class _FakeConnection:
    def __init__(self, api_url=None, auth=None, fail_model=False):
        self.api_url = api_url
        self.events: list = []
        self.fail_model = fail_model

    def client(self, store_id=None, model_id=None):
        return _FakeStoreClient(self, store_id, model_id)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None


CONTEXT_SUITE = {
    "model": {"schema_version": "1.1", "type_definitions": []},
    "tests": [
        {
            "tuples": [
                {"user": "u:1", "relation": "r", "object": "o:1", "condition": {"name": "c"}}
            ],
            "check": [
                {"user": "u:1", "object": "o:1", "context": {"x": 1}, "assertions": {"r": 1}}
            ],
            "list_objects": [
                {
                    "user": "u:1",
                    "type": "b",
                    "context": {"x": 1},
                    "assertions": {"r": ["b:1", "b:2"]},
                }
            ],
            "list_users": [
                {
                    "object": "o:1",
                    "user_filter": [{"type": "user"}],
                    "context": {"x": 1},
                    "assertions": {"r": {"users": ["user:z"]}},
                }
            ],
        },
        {"list_users": [{"object": "o:1", "assertions": {"r": None}}]},
    ],
}


async def test_openfga_backend_runs_with_context_and_cleans_up(tmp_path):
    conn = _FakeConnection()
    path = _write(tmp_path / "c.json", CONTEXT_SUITE)
    suite = await run_suite(path, _OpenFGABackend(conn))

    assert suite.backend == "openfga"
    assert [r.passed for r in suite.results] == [True, True, True, False]
    assert ("check", {"context": {"x": 1}}) in conn.events
    assert ("list_users", ["user"], {"context": {"x": 1}}) in conn.events
    assert conn.events.count(("delete_store", "st1")) == 2
    assert ("tuples", 1) in conn.events
    assert conn.events.count(("tuples", 1)) == 1  # the second test writes none


async def test_openfga_backend_generates_the_module_model(tmp_path):
    conn = _FakeConnection()
    path = _write(tmp_path / "g.json", {"tests": [{}]})
    await run_suite(path, _OpenFGABackend(conn))
    # Whatever is registered globally (other test modules register models
    # too, some with conditions), the generated model is what gets uploaded.
    keys = next(event[1] for event in conn.events if event[0] == "model")
    assert {"schema_version", "type_definitions"} <= set(keys)


async def test_openfga_backend_deletes_the_store_when_setup_fails():
    conn = _FakeConnection(fail_model=True)
    with pytest.raises(RuntimeError, match="bad model"):
        await _OpenFGABackend(conn).open({}, [])
    assert conn.events[-1] == ("delete_store", "st1")


async def test_command_uses_openfga_when_configured(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("py_authz.clients.openfga.OpenFGAConnection", _FakeConnection)
    for var in ("FGA_API_TOKEN", "FGA_CLIENT_ID"):
        monkeypatch.delenv(var, raising=False)
    path = _write(tmp_path / "c.json", {**CONTEXT_SUITE, "tests": CONTEXT_SUITE["tests"][:1]})

    assert await run_test_command([str(path)], api_url="http://fga") == 0
    assert "(openfga)" in capsys.readouterr().out


# ----------------------------------------------------------------------
# `py-authz check` / `py-authz diff`
# ----------------------------------------------------------------------


class _CheckClient:
    def __init__(self, allowed, seen):
        self.allowed = allowed
        self.seen = seen

    async def check(self, user, relation, obj, **kwargs):
        self.seen.append((user, relation, obj, kwargs))
        return self.allowed


@pytest.fixture
def fga_env(monkeypatch):
    for var in ("FGA_API_TOKEN", "FGA_CLIENT_ID", "FGA_MODEL_ID"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("FGA_API_URL", "http://fga")
    monkeypatch.setenv("FGA_STORE_ID", "store-1")
    made = []

    class Conn(_FakeConnection):
        def __init__(self, api_url, auth=None):
            super().__init__(api_url, auth)
            made.append(self)

        def client(self, store_id=None, model_id=None):
            made.append((store_id, model_id))
            return self.next_client

    Conn.next_client = None
    monkeypatch.setattr("py_authz.clients.openfga.OpenFGAConnection", Conn)
    return Conn, made


async def test_check_command_allowed_with_options(fga_env, capsys):
    Conn, made = fga_env
    seen = []
    Conn.next_client = _CheckClient(True, seen)

    code = await inspect_module.check_command(
        "user:anne",
        "viewer",
        "doc:1",
        model_id="m9",
        context='{"now": 1}',
        contextual_tuples=[["user:anne", "owner", "doc:1"]],
        consistency="higher",
        fail_on_deny=True,
    )

    assert code == 0
    assert capsys.readouterr().out == "allowed\n"
    assert made[0].api_url == "http://fga" and made[1] == ("store-1", "m9")
    kwargs = seen[0][3]
    assert kwargs["context"] == {"now": 1}
    assert kwargs["contextual_tuples"] == [
        {"user": "user:anne", "relation": "owner", "object": "doc:1"}
    ]
    assert kwargs["consistency"] == inspect_module.Consistency.HIGHER_CONSISTENCY


async def test_check_command_denied(fga_env, capsys):
    Conn, _ = fga_env
    Conn.next_client = _CheckClient(False, [])

    assert await inspect_module.check_command("u:1", "r", "o:1") == 0
    assert capsys.readouterr().out == "denied\n"
    assert await inspect_module.check_command("u:1", "r", "o:1", fail_on_deny=True) == 1
    capsys.readouterr()
    await inspect_module.check_command("u:1", "r", "o:1", json_output=True)
    assert json.loads(capsys.readouterr().out) == {
        "user": "u:1",
        "relation": "r",
        "object": "o:1",
        "allowed": False,
    }


@pytest.mark.parametrize("context", ["{not json", "[1]"])
async def test_check_command_rejects_bad_context(context):
    with pytest.raises(ConfigurationError, match="JSON object"):
        await inspect_module.check_command("u:1", "r", "o:1", context=context)


async def test_check_command_requires_a_store(monkeypatch):
    monkeypatch.setenv("FGA_API_URL", "http://fga")
    monkeypatch.delenv("FGA_STORE_ID", raising=False)
    with pytest.raises(ConfigurationError, match="FGA_STORE_ID"):
        await inspect_module.check_command("u:1", "r", "o:1")


class _Plan:
    def __init__(self, would_change, current):
        self.would_change = would_change
        self.current = current
        self.summary = "+ type doc"


@pytest.mark.parametrize(
    "would_change, current, json_output, exit_code, expected_code, expected_out",
    [
        (True, None, False, True, 1, "+ type doc\n"),
        (True, None, False, False, 0, "+ type doc\n"),
        (False, {"id": "m1"}, False, True, 0, "No changes (store model m1 matches).\n"),
        (
            True,
            {"id": "m1"},
            True,
            False,
            0,
            '{"would_change": true, "current_model_id": "m1", "summary": "+ type doc"}\n',
        ),
        (
            False,
            {"id": "m1"},
            True,
            False,
            0,
            '{"would_change": false, "current_model_id": "m1", "summary": null}\n',
        ),
    ],
)
async def test_diff_command(
    fga_env,
    monkeypatch,
    capsys,
    would_change,
    current,
    json_output,
    exit_code,
    expected_code,
    expected_out,
):
    Conn, made = fga_env
    Conn.next_client = object()

    async def fake_plan(self, client):
        assert client is Conn.next_client
        return _Plan(would_change, current)

    monkeypatch.setattr("py_authz.core.model_lifecycle.ModelLifecycle.plan", fake_plan)
    code = await inspect_module.diff_command(
        store_id="explicit", json_output=json_output, exit_code=exit_code
    )
    assert code == expected_code
    assert capsys.readouterr().out == expected_out
    assert made[1] == ("explicit", None)
