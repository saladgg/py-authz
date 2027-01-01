"""
Async client for the part of Keycloak's Admin REST API that tenant
onboarding needs (CP-20): users, realm roles, groups and memberships.

It authenticates as a confidential client with a service account
(client-credentials grant), never as an admin user. That service account
needs the `realm-management` roles `manage-users`, `view-users`,
`query-groups` and, to create realm roles, `manage-realm`.

Token *validation* is unrelated and lives in `py_authz.adapters.oidc`.
"""

from typing import Any
from urllib.parse import quote

import httpx

from py_authz.clients.openfga_auth import ClientCredentialsAuth
from py_authz.core.exceptions import (
    ConfigurationError,
    ExternalServiceError,
    ServiceTimeout,
    ServiceUnavailable,
    UpstreamRequestRejected,
)
from py_authz.utils.retry import retry_async

#: Attribute put on every role and group this client creates for a tenant.
#: Onboarding refuses to reuse a role or group without it: a pre-existing
#: `/admins` group could carry privileged role mappings, which Keycloak
#: subgroups inherit.
TENANT_ATTRIBUTE = "py_authz_tenant"


def _segment(value: str) -> str:
    """One URL path segment, with `/`, `:` etc. escaped."""
    return quote(value, safe="")


def owned_by_tenant(representation: dict[str, Any], tenant_id: str) -> bool:
    """Whether a role/group representation carries this tenant's marker."""
    return (representation.get("attributes") or {}).get(TENANT_ATTRIBUTE) == [tenant_id]


class KeycloakAdminClient:
    """
    Args:
        issuer: The realm's issuer URL, `https://<host>[/<path>]/realms/<realm>`.
            The admin and token endpoints are derived from it.
        client_id, client_secret: The confidential client to act as.
        timeout: Per-request timeout, in seconds.
        max_retries: Extra attempts for reads that fail to connect or time
            out. Writes are never retried.
        http_client: Optional client (tests). When omitted, one is created
            and closed by `aclose()`.
    """

    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        *,
        timeout: float = 10.0,
        max_retries: int = 2,
        http_client: httpx.AsyncClient | None = None,
    ):
        self.issuer = issuer.rstrip("/")
        base, sep, realm = self.issuer.rpartition("/realms/")
        if not (sep and base and realm) or "/" in realm:
            raise ConfigurationError(
                f"Not a Keycloak issuer (expected https://<host>/realms/<realm>): {issuer!r}"
            )
        self.realm = realm
        self.max_retries = max_retries
        self._admin_url = f"{base}/admin/realms/{realm}"
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=timeout)
        self._auth = ClientCredentialsAuth(
            token_url=f"{self.issuer}/protocol/openid-connect/token",
            client_id=client_id,
            client_secret=client_secret,
            target="Keycloak",
            http_client=self._client,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    async def find_user(
        self, *, username: str | None = None, email: str | None = None
    ) -> dict[str, Any] | None:
        """The user with exactly this username or email, if any (Keycloak
        compares both case-insensitively)."""
        params = {"exact": "true", "username": username, "email": email}
        response = await self._request(
            "GET", "/users", params={k: v for k, v in params.items() if v is not None}
        )
        users = response.json()
        return users[0] if users else None

    async def create_user(
        self,
        *,
        username: str,
        email: str | None = None,
        first_name: str | None = None,
        last_name: str | None = None,
    ) -> str:
        """Create an enabled user without a credential and return its id.
        `UPDATE_PASSWORD` is required at first sign-in; how the user gets
        there (an invite email, an admin-set temporary password) is the
        caller's business."""
        body = {
            "username": username,
            "email": email,
            "firstName": first_name,
            "lastName": last_name,
            "enabled": True,
            "emailVerified": False,
            "requiredActions": ["UPDATE_PASSWORD"],
        }
        return await self._create("/users", {k: v for k, v in body.items() if v is not None})

    async def delete_user(self, user_id: str) -> None:
        await self._request("DELETE", f"/users/{_segment(user_id)}")

    async def user_group_ids(self, user_id: str) -> set[str]:
        return {g["id"] for g in await self._pages(f"/users/{_segment(user_id)}/groups")}

    async def user_role_names(self, user_id: str) -> set[str]:
        """Realm roles mapped directly to the user."""
        response = await self._request("GET", f"/users/{_segment(user_id)}/role-mappings/realm")
        return {r["name"] for r in response.json()}

    async def add_user_to_group(self, user_id: str, group_id: str) -> None:
        await self._request("PUT", f"/users/{_segment(user_id)}/groups/{_segment(group_id)}")

    async def remove_user_from_group(self, user_id: str, group_id: str) -> None:
        await self._request("DELETE", f"/users/{_segment(user_id)}/groups/{_segment(group_id)}")

    async def add_user_role(self, user_id: str, role: dict[str, Any]) -> None:
        await self._request(
            "POST", f"/users/{_segment(user_id)}/role-mappings/realm", json=[_role_ref(role)]
        )

    async def remove_user_role(self, user_id: str, role: dict[str, Any]) -> None:
        await self._request(
            "DELETE", f"/users/{_segment(user_id)}/role-mappings/realm", json=[_role_ref(role)]
        )

    async def send_invite(self, user_id: str) -> None:
        """Email the user a link to set a password and verify the address.
        Needs SMTP configured on the realm."""
        await self._request(
            "PUT",
            f"/users/{_segment(user_id)}/execute-actions-email",
            json=["UPDATE_PASSWORD", "VERIFY_EMAIL"],
        )

    # ------------------------------------------------------------------
    # Realm roles
    # ------------------------------------------------------------------

    async def get_role(self, name: str) -> dict[str, Any] | None:
        return await self._get_or_none(f"/roles/{_segment(name)}")

    async def create_role(
        self, name: str, *, tenant_id: str, description: str | None = None
    ) -> None:
        body = {
            "name": name,
            "description": description or "",
            "attributes": {TENANT_ATTRIBUTE: [tenant_id]},
        }
        await self._request("POST", "/roles", json=body)

    async def delete_role(self, name: str) -> None:
        await self._request("DELETE", f"/roles/{_segment(name)}")

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------

    async def get_group(self, *path: str) -> dict[str, Any] | None:
        """The group at `/<path[0]>/<path[1]>/...`, if any."""
        return await self._get_or_none("/group-by-path/" + "/".join(_segment(p) for p in path))

    async def create_group(self, name: str, *, tenant_id: str, parent_id: str | None = None) -> str:
        path = f"/groups/{_segment(parent_id)}/children" if parent_id else "/groups"
        return await self._create(
            path, {"name": name, "attributes": {TENANT_ATTRIBUTE: [tenant_id]}}
        )

    async def delete_group(self, group_id: str) -> None:
        await self._request("DELETE", f"/groups/{_segment(group_id)}")

    async def group_role_names(self, group_id: str) -> set[str]:
        """Realm roles mapped directly to the group."""
        response = await self._request("GET", f"/groups/{_segment(group_id)}/role-mappings/realm")
        return {r["name"] for r in response.json()}

    async def add_group_role(self, group_id: str, role: dict[str, Any]) -> None:
        await self._request(
            "POST", f"/groups/{_segment(group_id)}/role-mappings/realm", json=[_role_ref(role)]
        )

    async def remove_group_role(self, group_id: str, role: dict[str, Any]) -> None:
        await self._request(
            "DELETE", f"/groups/{_segment(group_id)}/role-mappings/realm", json=[_role_ref(role)]
        )

    # ------------------------------------------------------------------
    # Tenants
    # ------------------------------------------------------------------

    async def delete_tenant(self, tenant_id: str) -> tuple[list[str], list[str]]:
        """
        Delete the groups and realm roles marked as this tenant's
        (`TENANT_ATTRIBUTE`). Users are never touched, and neither is a
        group someone else created, nor one that contains such a group.

        Returns:
            `(removed, kept)`: what was deleted, and the groups that were
            in the tenant's tree but left alone.
        """
        removed: list[str] = []
        kept: list[str] = []
        root = await self.get_group(tenant_id)
        if root is not None and not owned_by_tenant(root, tenant_id):
            kept.append(f"/{tenant_id}")
        elif root is not None:
            children = await self._pages(
                f"/groups/{_segment(root['id'])}/children", briefRepresentation="false"
            )
            for group in children:
                path = f"/{tenant_id}/{group['name']}"
                if owned_by_tenant(group, tenant_id) and not group.get("subGroupCount"):
                    await self.delete_group(group["id"])
                    removed.append(path)
                else:
                    kept.append(path)
            if not kept:
                await self.delete_group(root["id"])
                removed.append(f"/{tenant_id}")
        for role in await self._pages(
            "/roles", search=f"{tenant_id}:", briefRepresentation="false"
        ):
            if owned_by_tenant(role, tenant_id):
                await self.delete_role(role["name"])
                removed.append(role["name"])
        return removed, kept

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------

    async def _pages(
        self, path: str, *, page_size: int = 100, **params: str
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        while True:
            window = {**params, "first": len(items), "max": page_size}
            page = (await self._request("GET", path, params=window)).json()
            items.extend(page)
            if len(page) < page_size:
                return items

    async def _get_or_none(self, path: str) -> dict[str, Any] | None:
        try:
            return (await self._request("GET", path)).json()
        except UpstreamRequestRejected as exc:
            if exc.status_code == 404:
                return None
            raise

    async def _create(self, path: str, body: dict[str, Any]) -> str:
        """POST a new object; Keycloak answers 201 with its URL in `Location`."""
        response = await self._request("POST", path, json=body)
        created_id = response.headers.get("location", "").rstrip("/").rpartition("/")[2]
        if not created_id:
            raise ExternalServiceError(
                f"Keycloak returned no Location for POST {path}", service="keycloak"
            )
        return created_id

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        async def attempt() -> httpx.Response:
            return await self._client.request(
                method, f"{self._admin_url}{path}", auth=self._auth, **kwargs
            )

        try:
            response = await retry_async(
                attempt,
                retryable=(httpx.TimeoutException, httpx.ConnectError),
                max_retries=self.max_retries if method == "GET" else 0,
            )
        except httpx.TimeoutException as exc:
            raise ServiceTimeout(
                f"Keycloak {method} {path} timed out", service="keycloak", cause=exc
            ) from exc
        except httpx.HTTPError as exc:
            raise ServiceUnavailable(
                f"Unable to reach Keycloak for {method} {path}", service="keycloak", cause=exc
            ) from exc

        status = response.status_code
        if status < 400:
            return response
        if status in (401, 403):
            raise ConfigurationError(
                f"Keycloak refused {method} {path} ({status}): check the provisioning "
                "client's credentials, realm-management roles and, from Keycloak "
                "26.8.2, kc-admin-api client scope"
            )
        if status in (400, 404, 409, 422):
            detail = _error_detail(response)
            raise UpstreamRequestRejected(
                f"Keycloak rejected {method} {path}: {status}" + (f" — {detail}" if detail else ""),
                status_code=status,
                detail=detail,
                service="keycloak",
            )
        raise ExternalServiceError(f"Keycloak API error: {status}", service="keycloak")


def _role_ref(role: dict[str, Any]) -> dict[str, Any]:
    return {"id": role["id"], "name": role["name"]}


def _error_detail(response: httpx.Response) -> str | None:
    try:
        body = response.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    detail = body.get("errorMessage") or body.get("error")
    return str(detail) if detail else None
