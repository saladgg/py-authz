"""DX3-22: `py-authz audit purge`."""

import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta

import pytest

from py_authz.audit import postgres as audit_pg_module
from py_authz.cli import main as main_module
from py_authz.cli.commands import audit as audit_module
from py_authz.cli.commands.audit import audit_purge_command, parse_cutoff, parse_duration
from py_authz.core.exceptions import ConfigurationError, ExternalServiceError

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


class FakeQuery:
    instances: list["FakeQuery"] = []
    matching = 7
    deleted = 7
    error: Exception | None = None

    def __init__(self, dsn, **kwargs):
        self.dsn = dsn
        self.kwargs = kwargs
        self.purged: list[tuple] = []
        FakeQuery.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def count_before(self, before, *, tenant_id=None):
        if FakeQuery.error:
            raise FakeQuery.error
        self.counted = (before, tenant_id)
        return FakeQuery.matching

    async def purge(self, before, **kwargs):
        self.purged.append((before, kwargs))
        return FakeQuery.deleted


@pytest.fixture(autouse=True)
def fake_query(monkeypatch):
    FakeQuery.instances = []
    FakeQuery.matching = FakeQuery.deleted = 7
    FakeQuery.error = None
    monkeypatch.setattr(audit_pg_module, "PostgresAuditQuery", FakeQuery)
    monkeypatch.setenv("POSTGRES_DSN", "postgres://env/db")
    return FakeQuery


def _run(**kwargs):
    return asyncio.run(audit_purge_command(now=NOW, **kwargs))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("90d", timedelta(days=90)),
        ("12H", timedelta(hours=12)),
        ("2w", timedelta(weeks=2)),
        ("30m", timedelta(minutes=30)),
    ],
)
def test_parse_duration(text, expected):
    assert parse_duration(text) == expected


@pytest.mark.parametrize("text", ["", "0d", "90", "1y", "-3d"])
def test_parse_duration_rejects_garbage(text):
    with pytest.raises(ConfigurationError):
        parse_duration(text)


def test_parse_cutoff():
    assert parse_cutoff(older_than="1d", before=None, now=NOW) == NOW - timedelta(days=1)
    assert parse_cutoff(older_than=None, before="2026-01-01", now=NOW) == datetime(
        2026, 1, 1, tzinfo=UTC
    )
    aware = parse_cutoff(older_than=None, before="2026-01-01T00:00:00+03:00", now=NOW)
    assert aware.utcoffset() == timedelta(hours=3)
    for kwargs in ({"older_than": None, "before": None}, {"older_than": "1d", "before": "x"}):
        with pytest.raises(ConfigurationError, match="exactly one"):
            parse_cutoff(now=NOW, **kwargs)
    with pytest.raises(ConfigurationError, match="ISO"):
        parse_cutoff(older_than=None, before="yesterday", now=NOW)


def test_dry_run_counts_without_deleting(capsys):
    _run(older_than="90d", dry_run=True, tenant_id="acme")

    query = FakeQuery.instances[0]
    assert query.dsn == "postgres://env/db"
    assert query.counted == (NOW - timedelta(days=90), "acme")
    assert query.purged == []
    assert "would delete 7 row(s)" in capsys.readouterr().out


def test_purge_with_yes_reports_json(capsys):
    FakeQuery.deleted = 5
    _run(
        before="2026-06-01",
        yes=True,
        batch_size=100,
        max_batches=1,
        json_output=True,
        dsn="postgres://flag/db",
    )

    query = FakeQuery.instances[0]
    assert query.dsn == "postgres://flag/db"
    assert query.purged[0][1] == {"tenant_id": None, "batch_size": 100, "max_batches": 1}
    out = json.loads(capsys.readouterr().out)
    assert out == {
        "before": "2026-06-01T00:00:00+00:00",
        "tenant_id": None,
        "deleted": 5,
        "remaining": 2,
    }


def test_human_output_mentions_rows_left(capsys):
    FakeQuery.deleted = 5
    _run(older_than="1d", yes=True)
    assert "(2 left: --max-batches reached)" in capsys.readouterr().out
    FakeQuery.deleted = 7
    _run(older_than="1d", yes=True)
    assert "left" not in capsys.readouterr().out


def test_nothing_to_delete_needs_no_confirmation(monkeypatch, capsys):
    FakeQuery.matching = FakeQuery.deleted = 0
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    _run(older_than="1d")
    assert "deleted 0 row(s)" in capsys.readouterr().out


def test_refuses_without_yes_when_not_interactive(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(ConfigurationError, match="--yes"):
        _run(older_than="1d")
    assert FakeQuery.instances[0].purged == []


@pytest.mark.parametrize(("answer", "purged"), [("y", True), ("n", False)])
def test_interactive_confirmation(monkeypatch, capsys, answer, purged):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: answer)
    _run(older_than="1d")
    assert bool(FakeQuery.instances[0].purged) is purged
    if not purged:
        assert capsys.readouterr().out.strip() == "Aborted."


def test_interactive_abort_json(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    _run(older_than="1d", json_output=True)
    assert json.loads(capsys.readouterr().out) == {"aborted": True}


def test_bad_batch_size_and_postgres_errors():
    with pytest.raises(ConfigurationError, match="batch-size"):
        _run(older_than="1d", batch_size=0)
    FakeQuery.error = OSError("connection refused")
    with pytest.raises(ExternalServiceError, match="Postgres error"):
        _run(older_than="1d", dry_run=True)


def test_main_wires_the_subcommand(monkeypatch):
    seen = {}

    async def fake_command(**kwargs):
        seen.update(kwargs)

    monkeypatch.setattr(main_module, "audit_purge_command", fake_command)
    monkeypatch.setattr(main_module.anyio, "run", lambda func: asyncio.run(func()))
    monkeypatch.setattr(main_module, "setup_logging", lambda level: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "py-authz",
            "audit",
            "purge",
            "--older-than",
            "30d",
            "--tenant",
            "acme",
            "--batch-size",
            "50",
            "--max-batches",
            "3",
            "--dry-run",
            "--json",
        ],
    )

    main_module.main()

    assert seen == {
        "dsn": None,
        "older_than": "30d",
        "before": None,
        "tenant_id": "acme",
        "batch_size": 50,
        "max_batches": 3,
        "dry_run": True,
        "yes": False,
        "json_output": True,
    }


def test_audit_module_reuses_db_helpers():
    assert audit_module._db_call.__module__ == "py_authz.cli.commands.db"
