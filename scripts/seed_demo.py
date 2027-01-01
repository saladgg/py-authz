"""
Fill a local control plane with demo data, so every panel screen has
something on it: tenants onboarded from templates, operators at each role,
service accounts (one revoked), manual grants and revokes, denied requests
for the audit log, a migration and a failed onboarding.

    make dev            # starts everything, then runs this
    make dev-seed       # again, against a running `make dev`

Everything goes through the HTTP API, signed in as the demo operators, so
the data is what real use would have produced. Running it again adds only
what's missing. It refuses to talk to anything but this machine.
"""

import argparse
import asyncio
import json
import os
from urllib.parse import urlsplit

import httpx
import totp

#: Operator to system role. Each one's password is their username; alice
#: gets in through break-glass. `bob` holds no role, to see the panel's
#: "you need ..." states; `newcomer` must choose a password and
#: set up an authenticator first.
OPERATORS = {"grace": "admin", "omar": "operator", "nadia": "auditor", "bob": None}
PEOPLE = {**{name: [] for name in OPERATORS}, "newcomer": ["UPDATE_PASSWORD"]}

#: Tenant id to its staff, by what they may do, and its documents.
TENANTS = {
    "northwind-health": {
        "Clinicians": ["amina.yusuf", "peter.njoroge", "lucy.adhiambo"],
        "Records": ["samuel.kiprop"],
        "documents": ["intake-form", "referral-policy", "ward-rota"],
    },
    "baobab-logistics": {
        "Dispatch": ["wanjiru.kamau", "hassan.ali"],
        "Finance": ["ruth.chebet"],
        "documents": ["fleet-register", "fuel-report"],
    },
    "savanna-retail": {
        "Buyers": ["david.otieno"],
        "Stores": ["mercy.wambui", "brian.mutua"],
        "documents": ["price-list", "supplier-terms", "returns-policy"],
    },
    "umoja-savings": {
        "Tellers": ["faith.muthoni", "joseph.barasa"],
        "documents": ["loan-handbook"],
    },
}

SERVICE_ACCOUNTS = {
    "ci-deployer": ("Syncs models after a release", ["models:read", "models:write"]),
    "audit-exporter": ("Nightly export to the warehouse", ["audit:read", "tenants:read"]),
    "support-console": ("Read-only lookups for support", ["tuples:read", "tenants:read"]),
    "legacy-importer": ("Replaced by onboarding templates", ["tuples:write"]),
}
REVOKED_ACCOUNT = "legacy-importer"


def template(tenant: str, spec: dict[str, list[str]], *, broken: bool = False) -> str:
    """An onboarding template (JSON): the first group edits, others read."""
    documents = [f"document:{d}" for d in spec["documents"]]
    groups = [name for name in spec if name != "documents"]
    domain = f"{tenant}.example"
    users = [
        {
            "username": person,
            "email": f"{person}@{domain}",
            "first_name": person.partition(".")[0].capitalize(),
            "last_name": person.partition(".")[2].capitalize(),
            "groups": [group],
        }
        for group in groups
        for person in spec[group]
    ]
    lead = users[0]["username"]
    return json.dumps(
        {
            "version": 1,
            "tenant": {"id": tenant},
            "users": [*users, {"username": "alice", "email": "alice@example.com"}],
            "groups": [
                {"name": g, "roles": ["Editor" if i == 0 else "Reader"]}
                for i, g in enumerate(groups)
            ],
            "roles": [
                {"name": "Editor", "permissions": _permissions("editor", documents)},
                {"name": "Reader", "permissions": _permissions("viewer", documents)},
            ],
            "relationships": [
                {"user": f"user:{lead}", "relation": "owner", "object": documents[0]}
            ],
            "operators": [{"subject": "alice", "role": "owner"}],
            "checks": [
                {"user": f"user:{lead}", "relation": "viewer", "object": documents[-1]},
                # Nobody was given this, so a `broken` template undoes itself.
                {
                    "user": "user:alice",
                    "relation": "viewer",
                    "object": documents[0],
                    "allowed": broken,
                },
            ],
        },
        indent=2,
    )


def _permissions(relation: str, documents: list[str]) -> list[dict[str, str]]:
    return [{"relation": relation, "object": document} for document in documents]


class Seeder:
    def __init__(self, http: httpx.AsyncClient, issuer: str):
        self._http = http
        self._issuer = issuer
        self._tokens: dict[str, str] = {}

    async def sign_in(self, username: str) -> dict:
        response = await self._http.post(
            f"{self._issuer}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "py-authz-demo",
                "username": username,
                "password": username,
                "totp": totp.code(),
            },
        )
        response.raise_for_status()
        self._tokens[username] = response.json()["access_token"]
        return await self.call("GET", "/auth/me", user=username)

    async def call(
        self, method: str, path: str, *, user: str = "alice", expect: int = 200, **kwargs
    ) -> dict:
        response = await self._http.request(
            method,
            f"/api/v1{path}",
            headers={"Authorization": f"Bearer {self._tokens.get(user, user)}"},
            **kwargs,
        )
        if response.status_code != expect:
            raise SystemExit(f"{method} {path} gave {response.status_code}: {response.text[:500]}")
        return response.json()

    async def finished(self, path: str) -> dict:
        for _ in range(240):
            job = await self.call("GET", path)
            if job["status"] not in ("pending", "running"):
                return job
            await asyncio.sleep(0.25)
        raise SystemExit(f"{path} is still running after a minute")

    async def onboard(self, text: str, reason: str) -> dict:
        preview = await self.call("POST", "/onboarding/preview", json={"template": text})
        if not preview["valid"]:
            raise SystemExit(f"The demo template has problems: {preview['issues']}")
        job = await self.call(
            "POST",
            "/onboarding/apply",
            json={"template": text, "plan_hash": preview["plan_hash"], "reason": reason},
        )
        return await self.finished(f"/onboarding/jobs/{job['id']}")

    # ---- What gets seeded -------------------------------------------

    async def operators(self) -> None:
        subjects = {name: (await self.sign_in(name))["id"] for name in OPERATORS}
        held = await self.call("GET", "/operators/roles", params={"scope": "system"})
        already = {(grant["subject"], grant["role"]) for grant in held["items"]}
        for name, role in OPERATORS.items():
            if role and (subjects[name], role) not in already:
                await self._grant_role(subjects[name].removeprefix("user:"), role)

    async def _grant_role(self, subject: str, role: str, **extra) -> None:
        body = {"subject": subject, "role": role, "scope": "system"} | extra
        await self.call("POST", "/operators/roles", json=body)

    async def tenants(self) -> list[str]:
        """The tenants this run created."""
        listed = await self.call("GET", "/tenants", params={"limit": 500})
        new = [tenant for tenant in TENANTS if tenant not in listed["items"]]
        for tenant in new:
            job = await self.onboard(template(tenant, TENANTS[tenant]), "New customer")
            if job["status"] != "succeeded":
                raise SystemExit(f"Onboarding {tenant} {job['status']}: {job['result']}")
        if "sandbox" not in listed["items"]:
            await self.call("POST", "/tenants", json={"tenant_id": "sandbox"})
        return new

    async def failed_onboarding(self) -> None:
        spec = {"Crew": ["ann.korir"], "documents": ["site-plan"]}
        job = await self.onboard(template("kilima-build", spec, broken=True), "Pilot, wrong checks")
        if job["status"] != "failed":
            raise SystemExit(f"The onboarding meant to fail {job['status']}")

    async def manual_changes(self, tenant: str) -> None:
        document = {"type": "document", "id": TENANTS[tenant]["documents"][0]}
        change = {"user": "user:auditor.external", "relation": "viewer", "object": document}
        for path, reason in (
            ("grants", "External audit, two weeks"),
            ("revokes", "External audit finished"),
        ):
            await self.call("POST", f"/tenants/{tenant}/{path}", json=change | {"reason": reason})
        change = {"user": "user:locum.nurse", "relation": "editor", "object": document}
        await self.call(
            "POST", f"/tenants/{tenant}/grants", json=change | {"reason": "Holiday cover"}
        )

    async def service_accounts(self) -> None:
        listed = await self.call("GET", "/service-accounts")
        names = {account["name"] for account in listed["items"]}
        for name, (description, scopes) in SERVICE_ACCOUNTS.items():
            if name in names:
                continue
            account = await self.call(
                "POST",
                "/service-accounts",
                json={"name": name, "description": description, "scopes": scopes},
            )
            if name == REVOKED_ACCOUNT:
                await self.call("DELETE", f"/service-accounts/{account['id']}")
                continue
            await self._grant_role(account["id"], "auditor", subject_kind="service_account")
            await self.call("GET", "/auth/me", user=account["secret"])  # "last used"

    async def denied_requests(self) -> None:
        for path in ("/tenants", "/service-accounts", "/audit-logs"):
            await self.call("GET", path, user="bob", expect=403)

    async def migration(self) -> None:
        await self.call("POST", "/migrations", json={"dry_run": True, "all_tenants": True})
        job = await self.call("POST", "/migrations", json={"all_tenants": True})
        await self.finished(f"/migrations/{job['id']}")


async def seed(api_url: str, issuer: str) -> None:
    for url in (api_url, issuer):
        if urlsplit(url).hostname not in ("localhost", "127.0.0.1", "::1"):
            raise SystemExit(f"Refusing to write demo data to {url}: it isn't on this machine")

    async with httpx.AsyncClient(base_url=api_url, timeout=60) as http:
        seeder = Seeder(http, issuer)
        me = await seeder.sign_in("alice")
        if me["system_role"] != "owner":
            raise SystemExit("alice isn't system#owner here; set CONTROL_PLANE_BREAK_GLASS_SUBJECT")
        await seeder.operators()
        await seeder.service_accounts()
        new = await seeder.tenants()
        for tenant in new:
            await seeder.manual_changes(tenant)
        if new:
            await seeder.failed_onboarding()
            await seeder.denied_requests()
            await seeder.migration()
        print(f"Demo data is in place ({len(new)} tenants added).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fill a local control plane with demo data.")
    parser.add_argument("--api-url", default=os.environ.get("DEV_API_URL", "http://localhost:8010"))
    parser.add_argument(
        "--issuer",
        default=os.environ.get("DEV_OIDC_ISSUER", "http://localhost:8081/realms/py-authz-dev"),
    )
    args = parser.parse_args()
    asyncio.run(seed(args.api_url.rstrip("/"), args.issuer.rstrip("/")))
