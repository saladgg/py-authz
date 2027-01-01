"""
The control-plane API and the panel, running locally with demo data.

    make dev          # start both, seed them, stay in the foreground
    make dev-reset    # delete the demo realm, database and stores

Needs the docker compose services (`make dev` starts them). The demo has
its own Keycloak realm, Postgres database and OpenFGA stores, all named
below, so your `.env`, `.env.local` and `py-authz` data aren't used or
changed. What has to survive a restart is kept in `.dev/stack.json`.
"""

import argparse
import asyncio
import contextlib
import json
import os
import secrets
import signal
import socket
import sys
from contextlib import AsyncExitStack
from pathlib import Path

import asyncpg
import httpx
from local_realm import KEYCLOAK, ROOT, RealmAdmin
from seed_demo import PEOPLE, seed

from py_authz.clients.openfga import OpenFGAConnection

STATE = ROOT / ".dev/stack.json"
API_LOG = ROOT / ".dev/api.log"
REALM = "py-authz-dev"
DATABASE = "py_authz_dev"
ISSUER = f"{KEYCLOAK}/realms/{REALM}"
OPENFGA = os.environ.get("FGA_API_URL", "http://localhost:8082")
POSTGRES = os.environ.get("POSTGRES_DSN", "postgres://py_authz:py_authz@localhost:5433/py_authz")
DSN = POSTGRES.rpartition("/")[0] + f"/{DATABASE}"
REDIS = os.environ.get("DEV_REDIS_URL", "redis://localhost:6380/1")
API_PORT = int(os.environ.get("DEV_API_PORT", "8010"))
PANEL_PORT = int(os.environ.get("DEV_PANEL_PORT", "3001"))


def refuse_if_taken(port: int, variable: str) -> None:
    with socket.socket() as sock:
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"Port {port} is in use. Choose another: make dev {variable}=...")


async def prepare(stack: AsyncExitStack) -> dict[str, str]:
    """Create whatever is missing. A realm recreated from scratch gives
    alice a new id that the old RBAC store doesn't know, so if any part is
    gone, all of it is made again."""
    realms = await RealmAdmin.connect(stack)
    state = json.loads(STATE.read_text()) if STATE.exists() else None
    admin = await asyncpg.connect(POSTGRES)
    stack.push_async_callback(admin.close)
    has_database = await admin.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", DATABASE)
    if state and has_database and await realms.exists(REALM):
        return state

    await reset()
    print("Creating the demo realm, database and RBAC store ...")
    await realms.create(REALM, PEOPLE)
    await admin.execute(f'CREATE DATABASE "{DATABASE}"')
    async with OpenFGAConnection(OPENFGA) as openfga:
        store = await openfga.client().create_store(REALM)
    state = {
        "rbac_store": store,
        "alice": await realms.user_id(REALM, "alice"),
        "session_secret": secrets.token_urlsafe(48),
    }
    STATE.parent.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2))
    return state


async def reset() -> None:
    """Delete only what `prepare` and the demo API created."""
    async with AsyncExitStack() as stack:
        await (await RealmAdmin.connect(stack)).delete(REALM)
        openfga = await stack.enter_async_context(OpenFGAConnection(OPENFGA))
        admin = await asyncpg.connect(POSTGRES)
        stack.push_async_callback(admin.close)

        stores = [json.loads(STATE.read_text())["rbac_store"]] if STATE.exists() else []
        if await admin.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", DATABASE):
            db = await asyncpg.connect(DSN)
            try:
                if await db.fetchval("SELECT to_regclass('tenants')"):
                    stores += [
                        r["store_id"] for r in await db.fetch("SELECT store_id FROM tenants")
                    ]
            finally:
                await db.close()
        for store in stores:
            await openfga.client().delete_store(store)
        await admin.execute(f'DROP DATABASE IF EXISTS "{DATABASE}" WITH (FORCE)')
        STATE.unlink(missing_ok=True)


async def start(
    stack: AsyncExitStack,
    command: list[str],
    cwd: Path,
    env: dict[str, str],
    log: int | None = None,
):
    process = await asyncio.create_subprocess_exec(
        *command, cwd=cwd, env=os.environ | env, start_new_session=True, stdout=log, stderr=log
    )

    async def stop() -> None:
        # The whole group: `pnpm` and uvicorn's reloader have children.
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sig)
                await asyncio.wait_for(process.wait(), 10)
            except ProcessLookupError:
                return
            except TimeoutError:
                continue
            return

    stack.push_async_callback(stop)
    return process


async def wait_until_up(url: str) -> None:
    async with httpx.AsyncClient() as http:
        for _ in range(240):
            try:
                if (await http.get(url, timeout=30)).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.25)
    raise SystemExit(f"{url} didn't come up; see above, and {API_LOG}")


async def run(*, with_seed: bool) -> None:
    refuse_if_taken(API_PORT, "DEV_API_PORT")
    refuse_if_taken(PANEL_PORT, "DEV_PANEL_PORT")
    api_url, panel_url = f"http://localhost:{API_PORT}", f"http://localhost:{PANEL_PORT}"

    async with AsyncExitStack() as stack:
        state = await prepare(stack)
        for name in [k for k in os.environ if k.startswith("CONTROL_PLANE_")]:
            del os.environ[name]  # the developer's own settings, from `.env`
        api_env = {
            "FGA_API_URL": OPENFGA,
            "CONTROL_PLANE_FGA_API_URL": OPENFGA,
            "CONTROL_PLANE_FGA_STORE_ID": state["rbac_store"],
            "CONTROL_PLANE_POSTGRES_DSN": DSN,
            "CONTROL_PLANE_REDIS_URL": REDIS,
            "CONTROL_PLANE_OIDC_ISSUER": ISSUER,
            "CONTROL_PLANE_OIDC_AUDIENCE": "py-authz-demo",
            "CONTROL_PLANE_BREAK_GLASS_SUBJECT": state["alice"],
            "CONTROL_PLANE_KEYCLOAK_CLIENT_ID": "py-authz-provisioner",
            "CONTROL_PLANE_KEYCLOAK_CLIENT_SECRET": "provisioner-dev-secret",
            "CONTROL_PLANE_ALLOW_SHARED_UNAUTHENTICATED_FGA": "true",
        }
        api = [sys.executable, "-m", "uvicorn", "examples.14_control_plane_api:app"]
        api += ["--port", str(API_PORT), "--reload", "--reload-dir", "py_authz"]
        # Its log is long and would bury what this prints.
        log = stack.enter_context(open(API_LOG, "w"))  # noqa: SIM115 - the stack closes it
        processes = [
            await start(stack, api, ROOT, api_env, log.fileno()),
            await start(
                stack,
                ["pnpm", "exec", "next", "dev", "--port", str(PANEL_PORT)],
                ROOT / "control-panel",
                {
                    "CONTROL_PLANE_API_URL": api_url,
                    "OIDC_ISSUER": ISSUER,
                    "OIDC_CLIENT_ID": "py-authz-demo",
                    "OIDC_REDIRECT_URI": f"{panel_url}/api/auth/callback",
                    "SESSION_SECRET": state["session_secret"],
                },
            ),
        ]
        await asyncio.gather(
            wait_until_up(f"{api_url}/readyz"), wait_until_up(f"{panel_url}/login")
        )
        if with_seed:
            await seed(api_url, ISSUER)
        print(
            f"\n  Panel  {panel_url}   (API {api_url}, log .dev/api.log)\n"
            "  Sign in with the username as the password, and the code from `make otp`:\n"
            "    alice (owner), grace (admin), omar (operator), nadia (auditor),\n"
            "    bob (no role), newcomer (must set up 2FA and a password)\n"
            "  Ctrl-C stops both; the data stays until `make dev-reset`.\n",
            flush=True,
        )
        await asyncio.wait(
            [asyncio.create_task(p.wait()) for p in processes],
            return_when=asyncio.FIRST_COMPLETED,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the panel and API locally with demo data.")
    parser.add_argument("command", choices=["run", "reset"])
    parser.add_argument("--no-seed", action="store_true", help="start with no demo data")
    args = parser.parse_args()
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(reset() if args.command == "reset" else run(with_seed=not args.no_seed))
    if args.command == "reset":
        print("The demo realm, database and stores are deleted.")
