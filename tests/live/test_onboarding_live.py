"""
Live test for tenant onboarding (CP-20): a template applied through the
real API to a real Keycloak and OpenFGA, then checked from both sides.

The realm is a throwaway copy of `docker/keycloak/realm.json`, created and
deleted through Keycloak's bootstrap admin, so the shared dev realm is
never written to.
"""

import json
import os
import time
import uuid
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from examples.models import registry  # noqa: F401 — registers Folder/Document
from py_authz.control_plane.app import create_app
from py_authz.control_plane.settings import ControlPlaneSettings

from .conftest import (
    FGA_API_URL,
    KEYCLOAK_AUDIENCE,
    KEYCLOAK_ISSUER,
    REDIS_URL,
    requires_keycloak,
    requires_openfga,
    requires_postgres,
)
from .test_control_plane_live import rbac_store_id  # noqa: F401 — fixture

import totp  # isort: skip — in scripts/, which conftest puts on the path

pytestmark = [requires_openfga, requires_postgres, requires_keycloak]

REALM_FILE = Path(__file__).parents[2] / "docker/keycloak/realm.json"
TEMPLATE = """
version: 1
tenant: {id: %s}
users:
  - {username: jane, email: jane@acme.example, first_name: Jane, last_name: Doe, groups: [Eng team]}
  - {username: alice, email: alice@example.com, roles: [reader]}
groups:
  - {name: Eng team, roles: [writer]}
roles:
  - {name: writer, permissions: [{relation: editor, object: "folder:plans"}]}
  - {name: reader, permissions: [{relation: viewer, object: "document:q3"}]}
relationships:
  - {user: "folder:plans", relation: parent, object: "document:roadmap"}
operators:
  - {subject: jane, role: admin}
checks:
  - {user: "user:jane", relation: viewer, object: "document:roadmap"}
  - {user: "user:alice", relation: editor, object: "document:q3", allowed: false}
"""


class Realm:
    """A throwaway realm, plus the admin calls the assertions need."""

    def __init__(self):
        assert KEYCLOAK_ISSUER is not None
        self.base = KEYCLOAK_ISSUER.partition("/realms/")[0]
        self.name = f"onboarding-{uuid.uuid4().hex[:8]}"
        self.issuer = f"{self.base}/realms/{self.name}"
        self.http = httpx.Client(timeout=30)
        self.http.headers["Authorization"] = "Bearer " + self._token(
            "master",
            "admin-cli",
            os.environ.get("KEYCLOAK_ADMIN", "admin"),
            os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "admin"),
        )
        body = json.loads(REALM_FILE.read_text()) | {
            "realm": self.name,
            "otpPolicyCodeReusable": True,  # alice signs in more than once in 30 s
        }
        self.http.post(f"{self.base}/admin/realms", json=body).raise_for_status()

    def _token(self, realm, client_id, username, password) -> str:
        resp = httpx.post(
            f"{self.base}/realms/{realm}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": client_id,
                "username": username,
                "password": password,
                "totp": totp.code(),  # ignored for the admin, who has no 2FA
            },
        )
        resp.raise_for_status()
        return resp.json()["access_token"]

    def alice(self) -> dict[str, str]:
        token = self._token(self.name, KEYCLOAK_AUDIENCE, "alice", "alice")
        return {"Authorization": f"Bearer {token}"}

    def get(self, path, **params):
        resp = self.http.get(f"{self.base}/admin/realms/{self.name}{path}", params=params)
        resp.raise_for_status()
        return resp.json()

    def user_id(self, username) -> str | None:
        found = self.get("/users", username=username, exact="true")
        return found[0]["id"] if found else None

    def delete(self):
        self.http.delete(f"{self.base}/admin/realms/{self.name}").raise_for_status()
        self.http.close()


@pytest.fixture
def realm():
    created = Realm()
    try:
        yield created
    finally:
        created.delete()


@pytest.fixture
def api(realm, postgres_schema, postgres_dsn, rbac_store_id):  # noqa: F811 — fixture
    app = create_app(
        ControlPlaneSettings(
            fga_api_url=FGA_API_URL,
            rbac_fga_api_url=FGA_API_URL,
            rbac_fga_store_id=rbac_store_id,
            postgres_dsn=postgres_dsn,
            redis_url=REDIS_URL,
            oidc_issuer=realm.issuer,
            oidc_audience=KEYCLOAK_AUDIENCE,
            break_glass_subject=realm.user_id("alice"),
            keycloak_client_id="py-authz-provisioner",
            keycloak_client_secret="provisioner-dev-secret",  # noqa: S106 — dev realm
        )
    )
    with TestClient(app, headers=realm.alice()) as client:
        yield client


def onboard(api, text) -> dict:
    preview = api.post("/api/v1/onboarding/preview", json={"template": text}).json()
    assert preview["valid"], preview["issues"]
    job = api.post(
        "/api/v1/onboarding/apply",
        json={"template": text, "plan_hash": preview["plan_hash"], "reason": "live test"},
    ).json()
    deadline = time.monotonic() + 30
    while job["status"] in ("pending", "running"):
        assert time.monotonic() < deadline, job
        time.sleep(0.1)
        job = api.get(f"/api/v1/onboarding/jobs/{job['id']}").json()
    return job


def test_onboard_merge_and_roll_back(api, realm):
    tenant = f"acme-{uuid.uuid4().hex[:8]}"
    text = TEMPLATE % tenant

    job = onboard(api, text)
    assert job["status"] == "succeeded", job
    assert job["result"]["checks_passed"] == 2

    # Keycloak: jane was created and must set a password; alice was linked.
    jane = realm.user_id("jane")
    assert realm.get(f"/users/{jane}")["requiredActions"] == ["UPDATE_PASSWORD"]
    assert [g["path"] for g in realm.get(f"/users/{jane}/groups")] == [f"/{tenant}/Eng team"]
    group = realm.get(f"/group-by-path/{tenant}/Eng%20team")
    assert group["realmRoles"] == [f"{tenant}:writer"]
    alice_roles = realm.get(f"/users/{realm.user_id('alice')}/role-mappings/realm")
    assert f"{tenant}:reader" in {r["name"] for r in alice_roles}

    # Applying it again as a merge has nothing left to do.
    assert api.post("/api/v1/onboarding/preview", json={"template": text}).json()["valid"] is False
    grant = {"subject": realm.user_id("alice"), "scope": "tenant", "tenant_id": tenant}
    api.post("/api/v1/operators/roles", json={**grant, "role": "admin"}).raise_for_status()
    merge = text.replace(f"id: {tenant}", f"id: {tenant}, if_exists: merge")
    assert onboard(api, merge)["result"]["created"] == {}

    # A merge whose checks fail leaves both systems as they were.
    broken = merge.replace("users:\n", "users:\n  - {username: eve, groups: [Eng team]}\n", 1)
    broken += '  - {user: "user:eve", relation: owner, object: "document:q3"}\n'
    failed = onboard(api, broken)
    assert failed["status"] == "failed", failed
    assert failed["result"]["rolled_back"] > 0 and failed["result"]["rollback_failed"] == []
    assert realm.user_id("eve") is None
    assert onboard(api, merge)["result"]["created"] == {}

    # Deprovisioning takes its groups and roles with it, but no accounts.
    gone = api.delete(f"/api/v1/tenants/{tenant}").json()
    assert set(gone["keycloak_removed"]) == {
        f"/{tenant}",
        f"/{tenant}/Eng team",
        f"{tenant}:writer",
        f"{tenant}:reader",
    }
    assert gone["warnings"] == []
    assert realm.get("/groups", search=tenant) == []
    assert not [r for r in realm.get("/roles") if r["name"].startswith(tenant)]
    assert realm.user_id("jane") == jane


def test_a_failed_new_tenant_leaves_nothing(api, realm):
    tenant = f"acme-{uuid.uuid4().hex[:8]}"
    text = TEMPLATE % tenant + '  - {user: "user:jane", relation: owner, object: "folder:x"}\n'

    job = onboard(api, text)

    assert job["status"] == "failed" and job["result"]["rollback_failed"] == [], job
    assert realm.user_id("jane") is None
    assert not [r for r in realm.get("/roles") if r["name"].startswith(tenant)]
    assert not realm.get("/groups", search=tenant)
    assert tenant not in api.get("/api/v1/tenants").json()["items"]
