"""`py-authz audit purge` (DX3-22): batched audit-log retention."""

import json
import re
import sys
from datetime import UTC, datetime, timedelta

from py_authz.cli.commands.db import _db_call, _resolve_dsn
from py_authz.core.exceptions import ConfigurationError

_UNITS = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}
_DURATION = re.compile(r"(\d+)([mhdw])")


def parse_duration(text: str) -> timedelta:
    """`90d`, `12h`, `4w`, `30m` → a `timedelta`."""
    match = _DURATION.fullmatch(text.strip().lower())
    if not match or int(match.group(1)) == 0:
        raise ConfigurationError(
            f"Invalid duration {text!r}: use a positive number with m, h, d or w (e.g. 90d)"
        )
    return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})


def parse_cutoff(*, older_than: str | None, before: str | None, now: datetime) -> datetime:
    """Exactly one of `--older-than` (relative) or `--before` (ISO date/time)."""
    if (older_than is None) == (before is None):
        raise ConfigurationError("Pass exactly one of --older-than or --before")
    if older_than is not None:
        return now - parse_duration(older_than)
    try:
        cutoff = datetime.fromisoformat(before)  # type: ignore[arg-type]
    except ValueError as exc:
        raise ConfigurationError(f"Invalid --before {before!r}: expected an ISO date") from exc
    # A naive value means UTC, the same as the stored timestamps.
    return cutoff if cutoff.tzinfo else cutoff.replace(tzinfo=UTC)


def _confirm(count: int, cutoff: datetime, *, json_output: bool) -> bool:
    if not sys.stdin.isatty():
        raise ConfigurationError(
            "Refusing to purge audit logs non-interactively without --yes. "
            "Pass --dry-run first to preview, or --yes to confirm."
        )
    answer = input(f"Delete {count} audit row(s) older than {cutoff.isoformat()}? [y/N] ")
    if answer.strip().lower() in ("y", "yes"):
        return True
    print(json.dumps({"aborted": True}) if json_output else "Aborted.")
    return False


async def audit_purge_command(
    *,
    dsn: str | None = None,
    older_than: str | None = None,
    before: str | None = None,
    tenant_id: str | None = None,
    batch_size: int = 10_000,
    max_batches: int | None = None,
    dry_run: bool = False,
    yes: bool = False,
    json_output: bool = False,
    now: datetime | None = None,
) -> None:
    cutoff = parse_cutoff(older_than=older_than, before=before, now=now or datetime.now(UTC))
    if batch_size < 1:
        raise ConfigurationError("--batch-size must be at least 1")

    async def run(resolved_dsn: str) -> dict:
        from py_authz.audit.postgres import PostgresAuditQuery

        async with PostgresAuditQuery(resolved_dsn, pool_min_size=1, pool_max_size=1) as query:
            matching = await query.count_before(cutoff, tenant_id=tenant_id)
            if dry_run:
                return {"dry_run": True, "would_delete": matching}
            if matching and not yes and not _confirm(matching, cutoff, json_output=json_output):
                return {"aborted": True}
            deleted = await query.purge(
                cutoff, tenant_id=tenant_id, batch_size=batch_size, max_batches=max_batches
            )
            return {"deleted": deleted, "remaining": max(0, matching - deleted)}

    result = await _db_call(run, _resolve_dsn(dsn))
    if result.get("aborted"):
        return
    result = {"before": cutoff.isoformat(), "tenant_id": tenant_id, **result}
    if json_output:
        print(json.dumps(result))
    elif dry_run:
        print(f"would delete {result['would_delete']} row(s) older than {result['before']}")
    else:
        line = f"deleted {result['deleted']} row(s) older than {result['before']}"
        if result["remaining"]:
            line += f" ({result['remaining']} left: --max-batches reached)"
        print(line)
