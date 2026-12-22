"""
Run the control panel's Playwright tests against the real stack (CP-20).

    make services-up panel-e2e            # everything
    make panel-e2e ARGS="-g onboarding"   # arguments go to Playwright

Keycloak, OpenFGA and Postgres come from docker compose. Everything the
tests write goes into a realm, stores and a database created here and
deleted afterwards, so a developer's own realm and data aren't touched. The
API and a production build of the panel run on free ports.
"""

import asyncio
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid
from contextlib import AsyncExitStack
from pathlib import Path

import asyncpg
import httpx

from py_authz.clients.openfga import OpenFGAConnection

PANEL = Path(__file__).resolve().parents[1]
ROOT = PANEL.parent
KEYCLOAK = os.environ.get("KEYCLOAK_URL", "http://localhost:8081")
OPENFGA = os.environ.get("FGA_API_URL", "http://localhost:8082")
POSTGRES = os.environ.get("POSTGRES_DSN", "postgres://py_authz:py_authz@localhost:5433/py_authz")
RUN = f"e2e_{uuid.uuid4().hex[:8]}"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def create_realm(stack: AsyncExitStack) -> dict[str, str]:
    """A copy of the dev realm, plus `bob`, who holds no operator role, and
    `newcomer`, who has yet to choose a password."""
    http = await stack.enter_async_context(httpx.AsyncClient(base_url=KEYCLOAK, timeout=60))

    async def sign_in() -> None:
        token = await http.post(
            "/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": os.environ.get("KEYCLOAK_ADMIN", "admin"),
                "password": os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "admin"),
            },
        )
        token.raise_for_status()
        http.headers["Authorization"] = f"Bearer {token.json()['access_token']}"

    await sign_in()
    realm = json.loads((ROOT / "docker/keycloak/realm.json").read_text())
    realm["realm"] = RUN
    alice = next(u for u in realm["users"] if u["username"] == "alice")
    realm["users"] += [
        alice
        | {
            "username": name,
            "email": f"{name}@example.com",
            "credentials": [{"type": "password", "value": name, "temporary": False}],
            "requiredActions": actions,
        }
        for name, actions in (("bob", []), ("newcomer", ["UPDATE_PASSWORD"]))
    ]
    (await http.post("/admin/realms", json=realm)).raise_for_status()

    async def delete() -> None:
        await sign_in()  # admin tokens last a minute, less than a slow run
        (await http.delete(f"/admin/realms/{RUN}")).raise_for_status()

    stack.push_async_callback(delete)
    found = await http.get(f"/admin/realms/{RUN}/users", params={"username": "alice"})
    return {"issuer": f"{KEYCLOAK}/realms/{RUN}", "alice": found.json()[0]["id"]}


async def create_database(stack: AsyncExitStack) -> str:
    admin = await asyncpg.connect(POSTGRES)
    stack.push_async_callback(admin.close)
    await admin.execute(f'CREATE DATABASE "{RUN}"')
    stack.push_async_callback(admin.execute, f'DROP DATABASE "{RUN}" WITH (FORCE)')
    return POSTGRES.rpartition("/")[0] + f"/{RUN}"


async def delete_tenant_stores(dsn: str, openfga: OpenFGAConnection) -> None:
    db = await asyncpg.connect(dsn)
    try:
        for row in await db.fetch("SELECT store_id FROM tenants"):
            await openfga.client().delete_store(row["store_id"])
    finally:
        await db.close()


def start(stack: AsyncExitStack, name: str, command: list[str], cwd: Path, env: dict) -> None:
    log = open(PANEL / "test-results" / f"{name}.log", "w")  # noqa: SIM115 — closed below
    process = subprocess.Popen(  # noqa: S603 — fixed commands
        command, cwd=cwd, env=os.environ | env, stdout=log, stderr=subprocess.STDOUT
    )

    def stop() -> None:
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
        log.close()

    stack.callback(stop)


async def wait_until_up(url: str) -> None:
    deadline = time.monotonic() + 60
    async with httpx.AsyncClient() as http:
        while time.monotonic() < deadline:
            try:
                if (await http.get(url)).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.3)
    raise SystemExit(f"{url} didn't come up; see control-panel/test-results/*.log")


def build_panel() -> Path:
    """The standalone server, laid out as in the Dockerfile."""
    subprocess.run(["pnpm", "build"], cwd=PANEL, check=True)  # noqa: S607
    server = PANEL / ".next/standalone"
    shutil.copytree(PANEL / ".next/static", server / ".next/static", dirs_exist_ok=True)
    shutil.copytree(PANEL / "public", server / "public", dirs_exist_ok=True)
    return server


async def main(playwright_args: list[str]) -> int:
    server = build_panel()
    shutil.rmtree(PANEL / "test-results", ignore_errors=True)
    (PANEL / "test-results").mkdir()

    async with AsyncExitStack() as stack:
        realm = await create_realm(stack)
        dsn = await create_database(stack)
        openfga = await stack.enter_async_context(OpenFGAConnection(OPENFGA))
        rbac_store = await openfga.client().create_store(RUN)
        stack.push_async_callback(openfga.client().delete_store, rbac_store)

        api_url = f"http://localhost:{free_port()}"
        panel_url = f"http://localhost:{free_port()}"
        api_env = {k: "" for k in os.environ if k.startswith("CONTROL_PLANE_")} | {
            "FGA_API_URL": OPENFGA,
            "CONTROL_PLANE_PORT": api_url.rpartition(":")[2],
            "CONTROL_PLANE_FGA_API_URL": OPENFGA,
            "CONTROL_PLANE_FGA_STORE_ID": rbac_store,
            "CONTROL_PLANE_POSTGRES_DSN": dsn,
            "CONTROL_PLANE_OIDC_ISSUER": realm["issuer"],
            "CONTROL_PLANE_OIDC_AUDIENCE": "py-authz-demo",
            "CONTROL_PLANE_BREAK_GLASS_SUBJECT": realm["alice"],
            "CONTROL_PLANE_MODEL_MODULE": "models",
            "CONTROL_PLANE_KEYCLOAK_CLIENT_ID": "py-authz-provisioner",
            "CONTROL_PLANE_KEYCLOAK_CLIENT_SECRET": "provisioner-dev-secret",
            "CONTROL_PLANE_ALLOW_SHARED_UNAUTHENTICATED_FGA": "true",
            "PYTHONPATH": os.pathsep.join([str(PANEL / "e2e"), str(ROOT)]),
        }
        stack.push_async_callback(delete_tenant_stores, dsn, openfga)
        start(stack, "api", [sys.executable, "-m", "py_authz.control_plane"], ROOT, api_env)
        start(
            stack,
            "panel",
            ["node", "server.js"],
            server,
            {
                "NODE_ENV": "production",
                "HOSTNAME": "localhost",
                "PORT": panel_url.rpartition(":")[2],
                "CONTROL_PLANE_API_URL": api_url,
                "OIDC_ISSUER": realm["issuer"],
                "OIDC_CLIENT_ID": "py-authz-demo",
                "OIDC_REDIRECT_URI": f"{panel_url}/api/auth/callback",
                "SESSION_SECRET": uuid.uuid4().hex * 2,
            },
        )
        await asyncio.gather(
            wait_until_up(f"{api_url}/readyz"), wait_until_up(f"{panel_url}/login")
        )

        tests = await asyncio.create_subprocess_exec(
            "pnpm",
            "exec",
            "playwright",
            "test",
            *playwright_args,
            cwd=PANEL,
            env=os.environ
            | {"PANEL_URL": panel_url, "KEYCLOAK_URL": KEYCLOAK, "KEYCLOAK_REALM": RUN},
        )
        return await tests.wait()


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
