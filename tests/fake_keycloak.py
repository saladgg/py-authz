"""
An in-memory realm behind `httpx.MockTransport`: the endpoints
`KeycloakAdminClient` uses, answering as Keycloak 26 was observed to
(status codes, `Location` headers, case-insensitive exact search).
"""

import json
import re
from urllib.parse import unquote

import httpx

ISSUER = "https://kc.example.com/realms/acme-realm"


class FakeKeycloak:
    def __init__(self):
        self.users: dict[str, dict] = {}
        self.groups: dict[str, dict] = {}
        self.roles: dict[str, dict] = {}
        self.user_groups: dict[str, set[str]] = {}
        self.user_roles: dict[str, set[str]] = {}
        self.group_roles: dict[str, set[str]] = {}
        self.invited: list[str] = []
        self.requests: list[tuple[str, str]] = []
        #: `"METHOD path-regex"` -> an httpx.Response, or an exception to raise.
        self.failures: dict[str, httpx.Response | Exception] = {}
        self._next = 0

    @property
    def writes(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p in self.requests if m != "GET"]

    def http_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self._handle))

    # -- seeding ---------------------------------------------------------

    def _id(self, kind: str) -> str:
        self._next += 1
        return f"{kind}-{self._next}"

    def add_user(self, username, email=None, **extra) -> str:
        user_id = self._id("user")
        self.users[user_id] = {
            "id": user_id,
            "username": username.lower(),
            "email": email,
            "enabled": True,
            **extra,
        }
        self.user_groups[user_id], self.user_roles[user_id] = set(), {"default-roles"}
        return user_id

    def add_group(self, name, parent=None, attributes=None) -> str:
        group_id = self._id("group")
        path = f"{self.groups[parent]['path'] if parent else ''}/{name}"
        self.groups[group_id] = {
            "id": group_id,
            "name": name,
            "path": path,
            "attributes": attributes or {},
        }
        self.group_roles[group_id] = set()
        return group_id

    def add_role(self, name, attributes=None, description="") -> None:
        self.roles[name] = {
            "id": self._id("role"),
            "name": name,
            "description": description,
            "attributes": attributes or {},
        }

    # -- HTTP ------------------------------------------------------------

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "t", "expires_in": 300})
        assert request.headers["Authorization"] == "Bearer t"
        raw = request.url.raw_path.decode().split("?")[0].split("/admin/realms/acme-realm", 1)[1]
        self.requests.append((request.method, raw))
        for pattern, failure in self.failures.items():
            method, _, path = pattern.partition(" ")
            if method == request.method and re.fullmatch(path, raw):
                if isinstance(failure, Exception):
                    raise failure
                return failure
        body = json.loads(request.content) if request.content else None
        parts = [unquote(p) for p in raw.strip("/").split("/")]
        return self._route(request.method, parts, body, request.url.params)

    def _route(self, method, parts, body, params) -> httpx.Response:
        ok, missing = httpx.Response(204), httpx.Response(404, json={"error": "not found"})
        match (method, *parts):
            case ("GET", "users"):
                field = "username" if "username" in params else "email"
                wanted = params[field].lower()
                found = [u for u in self.users.values() if (u[field] or "").lower() == wanted]
                return httpx.Response(200, json=found)
            case ("POST", "users"):
                emails = {(u["email"] or "").lower() for u in self.users.values()} - {""}
                if (body.get("email") or "").lower() in emails:
                    return httpx.Response(409, json={"errorMessage": "User exists with same email"})
                return self._created("users", self.add_user(**_user_fields(body)))
            case ("DELETE", "users", user_id):
                return ok if self.users.pop(user_id, None) else missing
            case ("GET", "users", user_id, "groups"):
                ids = _window(sorted(self.user_groups[user_id]), params)
                return httpx.Response(200, json=[{"id": g} for g in ids])
            case ("PUT", "users", user_id, "groups", group_id):
                self.user_groups[user_id].add(group_id)
                return ok
            case ("DELETE", "users", user_id, "groups", group_id):
                self.user_groups[user_id].discard(group_id)
                return ok
            case ("PUT", "users", user_id, "execute-actions-email"):
                self.invited.append(user_id)
                return ok
            case (_, "users" | "groups" as kind, holder, "role-mappings", "realm"):
                held = (self.user_roles if kind == "users" else self.group_roles)[holder]
                if method == "GET":
                    return httpx.Response(200, json=[{"name": n} for n in sorted(held)])
                for ref in body:
                    assert self.roles[ref["name"]]["id"] == ref["id"]
                    (held.add if method == "POST" else held.discard)(ref["name"])
                return ok
            case ("GET", "roles"):
                assert params["briefRepresentation"] == "false"  # else no attributes
                found = [r for n, r in sorted(self.roles.items()) if params["search"] in n]
                return httpx.Response(200, json=_window(found, params))
            case ("GET", "groups", parent, "children"):
                assert params["briefRepresentation"] == "false"
                prefix = self.groups[parent]["path"] + "/"
                below = [g for g in self.groups.values() if g["path"].startswith(prefix)]
                children = [
                    g | {"subGroupCount": sum(b["path"].startswith(g["path"] + "/") for b in below)}
                    for g in below
                    if "/" not in g["path"].removeprefix(prefix)
                ]
                return httpx.Response(200, json=_window(children, params))
            case ("GET", "roles", name):
                role = self.roles.get(name)
                return httpx.Response(200, json=role) if role else missing
            case ("POST", "roles"):
                self.add_role(body["name"], body["attributes"], body["description"])
                return httpx.Response(201)
            case ("DELETE", "roles", name):
                return ok if self.roles.pop(name, None) else missing
            case ("GET", "group-by-path", *names):
                path = "/" + "/".join(names)
                found = [g for g in self.groups.values() if g["path"] == path]
                return httpx.Response(200, json=found[0]) if found else missing
            case ("POST", "groups"):
                return self._created("groups", self.add_group(body["name"], None, _attrs(body)))
            case ("POST", "groups", parent, "children"):
                return self._created("groups", self.add_group(body["name"], parent, _attrs(body)))
            case ("DELETE", "groups", group_id):
                return ok if self.groups.pop(group_id, None) else missing
        raise AssertionError(f"FakeKeycloak has no {method} {parts}")

    @staticmethod
    def _created(kind: str, object_id: str) -> httpx.Response:
        return httpx.Response(
            201, headers={"Location": f"https://kc.example.com/admin/{kind}/{object_id}"}
        )


def _window(items: list, params) -> list:
    first = int(params["first"])
    return items[first : first + int(params["max"])]


def _attrs(body: dict) -> dict:
    return body.get("attributes", {})


def _user_fields(body: dict) -> dict:
    return {
        "username": body["username"],
        "email": body.get("email"),
        "requiredActions": body.get("requiredActions"),
        "firstName": body.get("firstName"),
    }
