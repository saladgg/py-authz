"""`py-authz check` and `py-authz diff` (DX3-21)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager

from py_authz.cli.config import get_env
from py_authz.core.exceptions import ConfigurationError
from py_authz.core.types import Consistency

_CONSISTENCY = {
    "higher": Consistency.HIGHER_CONSISTENCY,
    "minimize": Consistency.MINIMIZE_LATENCY,
}


@asynccontextmanager
async def _store_client(api_url: str | None, store_id: str | None, model_id: str | None):
    from py_authz.clients.openfga import OpenFGAConnection
    from py_authz.clients.openfga_auth import OpenFGACredentials

    api_url = api_url or get_env("FGA_API_URL", required=True)
    store_id = store_id or get_env("FGA_STORE_ID", required=True)
    model_id = model_id or get_env("FGA_MODEL_ID", default=None)
    async with OpenFGAConnection(
        api_url, auth=OpenFGACredentials.from_env("FGA_").build_auth()
    ) as connection:
        yield connection.client(store_id, model_id)


def _parse_context(context: str | None) -> dict | None:
    if not context:
        return None
    try:
        value = json.loads(context)
    except ValueError as exc:
        raise ConfigurationError(f"--context must be a JSON object: {exc}") from exc
    if not isinstance(value, dict):
        raise ConfigurationError("--context must be a JSON object")
    return value


async def check_command(
    user: str,
    relation: str,
    object: str,
    *,
    api_url: str | None = None,
    store_id: str | None = None,
    model_id: str | None = None,
    context: str | None = None,
    contextual_tuples: list[list[str]] | None = None,
    consistency: str | None = None,
    json_output: bool = False,
    fail_on_deny: bool = False,
) -> int:
    """One OpenFGA check. Returns the exit code (1 when denied and
    `fail_on_deny`)."""
    kwargs: dict = {}
    parsed = _parse_context(context)
    if parsed:
        kwargs["context"] = parsed
    if contextual_tuples:
        kwargs["contextual_tuples"] = [
            {"user": u, "relation": r, "object": o} for u, r, o in contextual_tuples
        ]
    if consistency:
        kwargs["consistency"] = _CONSISTENCY[consistency]
    async with _store_client(api_url, store_id, model_id) as client:
        allowed = await client.check(user, relation, object, **kwargs)
    if json_output:
        print(
            json.dumps({"user": user, "relation": relation, "object": object, "allowed": allowed})
        )
    else:
        print("allowed" if allowed else "denied")
    return 1 if fail_on_deny and not allowed else 0


async def diff_command(
    *,
    api_url: str | None = None,
    store_id: str | None = None,
    json_output: bool = False,
    exit_code: bool = False,
) -> int:
    """What `sync` would change, without uploading. Returns the exit code
    (1 when there is a change and `exit_code`)."""
    from py_authz.core.model_lifecycle import ModelLifecycle

    async with _store_client(api_url, store_id, None) as client:
        plan = await ModelLifecycle().plan(client)
    current_id = (plan.current or {}).get("id")
    if json_output:
        print(
            json.dumps(
                {
                    "would_change": plan.would_change,
                    "current_model_id": current_id,
                    "summary": plan.summary if plan.would_change else None,
                }
            )
        )
    elif plan.would_change:
        print(plan.summary)
    else:
        print(f"No changes (store model {current_id} matches).")
    return 1 if exit_code and plan.would_change else 0
