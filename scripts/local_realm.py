"""
Separate copies of the dev Keycloak realm, for `scripts/dev_stack.py` and
the control panel's Playwright run. Each works in a realm of its own, so a
developer's `py-authz` realm isn't touched.
"""

import json
import os
from contextlib import AsyncExitStack
from pathlib import Path

import httpx
import totp

ROOT = Path(__file__).resolve().parents[1]
KEYCLOAK = os.environ.get("KEYCLOAK_URL", "http://localhost:8081")


class RealmAdmin:
    """Creates and deletes whole realms as Keycloak's bootstrap admin."""

    def __init__(self, http: httpx.AsyncClient):
        self._http = http

    @classmethod
    async def connect(cls, stack: AsyncExitStack) -> "RealmAdmin":
        return cls(
            await stack.enter_async_context(httpx.AsyncClient(base_url=KEYCLOAK, timeout=60))
        )

    async def _sign_in(self) -> None:
        # Before every call: admin tokens last a minute, less than a slow run.
        token = await self._http.post(
            "/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": os.environ.get("KEYCLOAK_ADMIN", "admin"),
                "password": os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "admin"),
            },
        )
        token.raise_for_status()
        self._http.headers["Authorization"] = f"Bearer {token.json()['access_token']}"

    async def create(self, name: str, people: dict[str, list[str]]) -> None:
        """A copy of the dev realm called `name`, plus `people`: username to
        required actions. Everyone's password is their username, and all but
        `newcomer` have the development authenticator (`scripts/totp.py`)."""
        await self._sign_in()
        realm = json.loads((ROOT / "docker/keycloak/realm.json").read_text())
        realm["realm"] = name
        # Scripts and tests sign in several times within one code's 30 seconds.
        realm["otpPolicyCodeReusable"] = True
        alice = next(u for u in realm["users"] if u["username"] == "alice")
        realm["users"] += [
            alice
            | {
                "username": person,
                "firstName": person.capitalize(),
                "email": f"{person}@example.com",
                "credentials": [
                    {"type": "password", "value": person, "temporary": False},
                    *([] if person == "newcomer" else [totp.credential()]),
                ],
                "requiredActions": actions,
            }
            for person, actions in people.items()
        ]
        (await self._http.post("/admin/realms", json=realm)).raise_for_status()

    async def exists(self, name: str) -> bool:
        await self._sign_in()
        return (await self._http.get(f"/admin/realms/{name}")).status_code == 200

    async def delete(self, name: str) -> None:
        await self._sign_in()
        response = await self._http.delete(f"/admin/realms/{name}")
        if response.status_code != 404:
            response.raise_for_status()

    async def user_id(self, name: str, username: str) -> str:
        await self._sign_in()
        found = await self._http.get(
            f"/admin/realms/{name}/users", params={"username": username, "exact": "true"}
        )
        found.raise_for_status()
        return found.json()[0]["id"]
