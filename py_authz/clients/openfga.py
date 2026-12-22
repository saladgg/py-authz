import copy
import re

import httpx

from py_authz.clients.expand_path import find_path
from py_authz.clients.openfga_auth import PresharedKeyAuth
from py_authz.core.exceptions import (
    ConfigurationError,
    ExternalServiceError,
    ServiceTimeout,
    ServiceUnavailable,
    UpstreamRequestRejected,
)
from py_authz.core.tracing import inject_trace_context, start_span
from py_authz.core.types import Consistency
from py_authz.utils.retry import retry_async

#: Failures where the request provably never reached OpenFGA — safe to
#: retry for *any* call, including non-idempotent ones (REL3-6).
_NEVER_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)

#: Additionally retried for idempotent calls: a read timeout (the server
#: may or may not have processed the request — harmless to repeat when
#: repeating can't change anything).
_IDEMPOTENT_RETRYABLE = (*_NEVER_SENT, httpx.TimeoutException)

#: Transient HTTP statuses retried for idempotent calls (REL3-17).
_RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})

#: OpenFGA statuses that mean "your request is invalid", not "I'm
#: unavailable" — surfaced as `UpstreamRequestRejected` (ARCH3-7).
_REJECTED_STATUSES = frozenset({400, 404, 409, 422})


class _RetryableStatus(Exception):
    def __init__(self, response: httpx.Response):
        super().__init__(f"retryable status {response.status_code}")
        self.response = response


#: OpenFGA's own cap on combined tuple operations (writes + deletes
#: together) in a single Write request.
_MAX_TUPLES_PER_WRITE = 100

#: `/stores/<id>` in a request path, for low-cardinality span names (DX3-20).
_STORE_IN_PATH = re.compile(r"^/stores/[^/?]+")

#: OpenFGA's default `max-checks-per-batch-check` (DX3-19).
_MAX_CHECKS_PER_BATCH = 50


def _subject_string(user: dict) -> str:
    """Flatten a ListUsers result (`object` / `userset` / `wildcard`) to
    the tuple-style string used everywhere else (DX3-19)."""
    if "object" in user:
        obj = user["object"]
        return f"{obj['type']}:{obj['id']}"
    if "userset" in user:
        us = user["userset"]
        return f"{us['type']}:{us['id']}#{us['relation']}"
    return f"{user['wildcard']['type']}:*"


def _user_filter(spec: str) -> dict:
    """`"user"` → `{"type": "user"}`; `"group#member"` → with relation."""
    type_name, _, relation = spec.partition("#")
    return {"type": type_name, "relation": relation} if relation else {"type": type_name}


def _chunk_tuple_operations(
    writes: list[dict],
    deletes: list[dict],
    chunk_size: int,
):
    """
    Yield `(write_batch, delete_batch)` pairs, each with a combined size
    of at most `chunk_size`.

    When `writes`/`deletes` together already fit in one chunk (the common
    case — including the "both empty" case), yields exactly the original
    two lists once, unchanged, so callers observe the same single-request
    behavior as before this existed.
    """
    if len(writes) + len(deletes) <= chunk_size:
        yield (writes, deletes)
        return

    tagged = [("w", t) for t in writes] + [("d", t) for t in deletes]
    for i in range(0, len(tagged), chunk_size):
        batch = tagged[i : i + chunk_size]
        yield (
            [t for kind, t in batch if kind == "w"],
            [t for kind, t in batch if kind == "d"],
        )


class OpenFGAClient:
    """
    Async client for interacting with the OpenFGA API.

    This class abstracts away HTTP communication and provides a clean,
    minimal interface for authorization checks.

    Features:
        - Async HTTP requests (httpx)
        - Timeout handling
        - Basic retry mechanism
        - Error mapping to domain-specific exceptions

    Notes:
        - This client is intentionally minimal (only check for now).
        - Additional APIs (write, list objects, etc.) can be added later.
    """

    def __init__(
        self,
        api_url: str,
        store_id: str | None,
        model_id: str | None,
        *,
        timeout: float = 2.0,
        max_retries: int = 2,
        http_client: httpx.AsyncClient | None = None,
        idempotent_writes: bool = True,
        list_objects_timeout: float = 10.0,
        list_objects_max_results: int | None = 1000,
        api_token: str | None = None,
        auth: httpx.Auth | None = None,
        consistency: Consistency | None = None,
    ):
        """
        Initialize the OpenFGA client.

        Prefer `OpenFGAConnection(...).client(store_id, model_id)` when
        talking to more than one store: every client built that way shares
        one connection pool, credentials and retry policy (ARCH3-11).

        Args:
            api_url (str):
                Base URL of the OpenFGA API.
                Example: "http://localhost:8080"

            store_id (str):
                OpenFGA store identifier.

            model_id (str):
                Authorization model ID.

            timeout (float):
                Request timeout in seconds.

            max_retries (int):
                Number of retry attempts for transient failures.

            http_client (Optional[httpx.AsyncClient]):
                Optional injected HTTP client (useful for testing).

            idempotent_writes (bool):
                Send OpenFGA's `on_duplicate: "ignore"` / `on_missing:
                "ignore"` write options (OpenFGA >= 1.8), so granting an
                existing tuple or revoking a missing one succeeds, and a
                write can be safely retried after a read timeout (ARCH3-10,
                REL3-6). Set `False` for an older server that rejects the
                options — writes are then only retried when the request
                provably never reached the server.

            list_objects_timeout (float):
                Timeout for `list_objects()` specifically (REL3-17).
                ListObjects is OpenFGA's most expensive endpoint and its
                own server-side deadline (3s by default) exceeds the
                general `timeout`; it is also never retried on a read
                timeout, since repeating a slow query just multiplies load.

            list_objects_max_results (Optional[int]):
                The server's ListObjects result cap
                (`OPENFGA_LIST_OBJECTS_MAX_RESULTS`, 1000 by default).
                OpenFGA cuts the result at this many objects without saying
                so; `AuthzEngine.list_objects()` treats a result this long
                as possibly truncated and logs and counts it (REL3-17).
                Match it to your server's setting; `None` disables the
                check.

            api_token (Optional[str]):
                OpenFGA preshared key (`OPENFGA_AUTHN_METHOD=preshared`),
                sent as `Authorization: Bearer <key>` (SEC3-5).

            auth (Optional[httpx.Auth]):
                Any other `httpx.Auth`, e.g.
                `py_authz.clients.openfga_auth.ClientCredentialsAuth` for
                OpenFGA's OIDC authn. Mutually exclusive with `api_token`.
                Ignored when `http_client` is given (configure auth on that
                client instead).

            consistency (Optional[Consistency]):
                Default consistency for every read (check, batch_check,
                list_objects, list_users, expand, read_tuples) that
                doesn't pass its own (DX3-19). `None` sends nothing, so
                the server's default applies.
        """
        if api_token and auth is not None:
            raise ConfigurationError("Pass either api_token or auth, not both")
        self.api_url = api_url.rstrip("/")
        self.store_id = store_id
        self.model_id = model_id
        self.timeout = timeout
        self.max_retries = max_retries
        self.idempotent_writes = idempotent_writes
        self.list_objects_timeout = list_objects_timeout
        self.list_objects_max_results = list_objects_max_results
        self.consistency = consistency

        if api_token:
            auth = PresharedKeyAuth(api_token)
        self.auth = auth

        # A view made by `with_store()` shares its parent's pool and leaves
        # it open on `aclose()`; only the client that created (or was
        # handed) the pool closes it.
        self._owns_client = True
        self._client = http_client or httpx.AsyncClient(
            base_url=self.api_url,
            timeout=self.timeout,
            auth=auth,
        )

    @property
    def authenticated(self) -> bool:
        """Whether requests carry OpenFGA credentials (`api_token`/`auth`)."""
        return self.auth is not None

    def with_store(self, store_id: str | None, model_id: str | None = None) -> "OpenFGAClient":
        """
        A client for another store that shares this one's connection pool,
        credentials, timeouts and retry policy (ARCH3-11).

        The view owns nothing: its `aclose()` is a no-op, so dropping it
        (e.g. `MultiTenantAuthz` evicting a tenant) can never close a pool
        a concurrent request is still using. Close the parent (or the
        `OpenFGAConnection`) once, at shutdown.
        """
        view = copy.copy(self)
        view.store_id = store_id
        view.model_id = model_id
        view._owns_client = False
        return view

    @classmethod
    def for_tenant(
        cls,
        *,
        api_url: str,
        store_id: str | None = None,
        model_id: str | None = None,
        timeout: float = 2.0,
        max_retries: int = 2,
        http_client: httpx.AsyncClient | None = None,
        idempotent_writes: bool = True,
        api_token: str | None = None,
        auth: httpx.Auth | None = None,
    ) -> "OpenFGAClient":
        """
        Construct an `OpenFGAClient` scoped to one tenant's store.

        This is exactly `OpenFGAClient(...)` — a single named
        constructor for the shape every tenant-lifecycle call site needs
        (`TenantManager.provision()`, `MultiTenantAuthz.for_tenant()`,
        `MigrationManager`), all of which previously hand-built an
        `OpenFGAClient` independently (see ARCH2-20). `store_id`/
        `model_id` default to `None` since `TenantManager.provision()`
        constructs a client *before* a store exists (it assigns
        `client.store_id` once `create_store()` returns one). Routing
        every such call site through here means a future required
        constructor parameter (e.g. auth credentials) only needs adding
        in one place.

        Args:
            api_url: Base URL of the OpenFGA API.
            store_id: OpenFGA store identifier, if already known.
            model_id: Authorization model ID, if already known.
            timeout: Request timeout in seconds.
            max_retries: Number of retry attempts for transient failures.
            http_client: Optional injected HTTP client (useful for testing).
            api_token, auth: OpenFGA credentials (SEC3-5) — see `__init__`.

        Each call builds a client with its own connection pool. Code that
        resolves many stores should use `OpenFGAConnection.client()`
        instead (ARCH3-11).
        """
        return cls(
            api_url=api_url,
            store_id=store_id,
            model_id=model_id,
            timeout=timeout,
            max_retries=max_retries,
            http_client=http_client,
            idempotent_writes=idempotent_writes,
            api_token=api_token,
            auth=auth,
        )

    def _with_consistency(self, payload: dict, consistency: Consistency | None) -> dict:
        chosen = consistency or self.consistency
        if chosen is not None:
            payload["consistency"] = Consistency(chosen).value
        return payload

    async def check(
        self,
        user: str,
        relation: str,
        object: str,
        *,
        contextual_tuples: list[dict] | None = None,
        context: dict | None = None,
        consistency: Consistency | None = None,
    ) -> bool:
        """
        Perform an authorization check via OpenFGA.

        Args:
            user (str):
                User identifier (e.g., "user:123")

            relation (str):
                Relation/action (e.g., "viewer")

            object (str):
                Object identifier (e.g., "document:456")

            contextual_tuples (Optional[list[dict]]):
                Per-request tuples that participate in evaluation but are
                not persisted. Each dict has keys: user, relation, object.

            context (Optional[dict]):
                Context values for OpenFGA conditions (ABAC). Forwarded
                to the model's condition expressions verbatim.

            consistency (Optional[Consistency]):
                Overrides the client's default (DX3-19).

        Returns:
            bool:
                True if allowed, False otherwise.

        Raises:
            ServiceTimeout:
                If the request times out.

            ServiceUnavailable:
                If the OpenFGA service is unreachable.

            ExternalServiceError:
                For other API-related failures.
        """
        endpoint = f"/stores/{self.store_id}/check"

        payload: dict = {
            "tuple_key": {
                "user": user,
                "relation": relation,
                "object": object,
            },
            "authorization_model_id": self.model_id,
        }

        if contextual_tuples:
            payload["contextual_tuples"] = {"tuple_keys": contextual_tuples}

        if context:
            payload["context"] = context
        self._with_consistency(payload, consistency)

        data = await self._request("POST", endpoint, json=payload, idempotent=True)
        return data.get("allowed", False)

    async def batch_check(
        self,
        checks: list[dict],
        *,
        consistency: Consistency | None = None,
    ) -> list[bool | Exception]:
        """
        Many checks in few requests, via `POST /batch-check` (OpenFGA
        1.8+, DX3-19).

        Args:
            checks: `{"user", "relation", "object"}` dicts, each optionally
                with `contextual_tuples` (list of tuple dicts) and
                `context`.
            consistency: overrides the client's default.

        Returns:
            One entry per check, in input order: the decision, or an
            `UpstreamRequestRejected` when OpenFGA reported an error for
            that check alone. A failure of the whole request raises, as
            any other call does. Sent in chunks of 50 (the server's
            default `max-checks-per-batch-check`).
        """
        results: list[bool | Exception] = []
        for start in range(0, len(checks), _MAX_CHECKS_PER_BATCH):
            chunk = checks[start : start + _MAX_CHECKS_PER_BATCH]
            items = []
            for index, item in enumerate(chunk):
                entry: dict = {
                    "tuple_key": self._tuple(item["user"], item["relation"], item["object"]),
                    "correlation_id": str(index),
                }
                if item.get("contextual_tuples"):
                    entry["contextual_tuples"] = {"tuple_keys": item["contextual_tuples"]}
                if item.get("context"):
                    entry["context"] = item["context"]
                items.append(entry)
            payload = self._with_consistency(
                {"checks": items, "authorization_model_id": self.model_id}, consistency
            )
            data = await self._request(
                "POST", f"/stores/{self.store_id}/batch-check", json=payload, idempotent=True
            )
            by_id = data.get("result") or {}
            for index in range(len(chunk)):
                outcome = by_id.get(str(index))
                if outcome is None:
                    results.append(
                        ExternalServiceError(
                            "OpenFGA batch-check returned no result for this check",
                            service="openfga",
                        )
                    )
                elif outcome.get("error"):
                    error = outcome["error"]
                    results.append(
                        UpstreamRequestRejected(
                            f"OpenFGA rejected check: {error.get('message', error)}",
                            status_code=400,
                            detail=error.get("message"),
                        )
                    )
                else:
                    results.append(bool(outcome.get("allowed", False)))
        return results

    async def _request(
        self,
        method: str,
        path: str,
        json: dict | None = None,
        *,
        idempotent: bool,
        timeout: float | None = None,
        retry_read_timeouts: bool = True,
    ) -> dict:
        """
        Shared HTTP helper behind every OpenFGA call.

        Retry policy depends on whether repeating the request is safe
        (REL3-6). Every call retries failures where the request provably
        never reached the server (connect errors/timeouts, pool
        exhaustion). Only `idempotent` calls also retry read timeouts —
        previously `create_store()` and writes retried a read timeout
        too, which after a server-side commit created a duplicate,
        orphaned store or failed with "tuple already exists" despite
        having succeeded — and transient 429/502/503/504 responses.

        Errors are classified (ARCH3-7): 400/404/409/422 →
        `UpstreamRequestRejected` (a client/config error); timeouts →
        `ServiceTimeout`; connect errors → `ServiceUnavailable`; any
        other non-2xx or unexpected failure → `ExternalServiceError`.
        """
        template = _STORE_IN_PATH.sub("/stores/{store_id}", path.split("?", 1)[0])
        with start_span(
            f"OpenFGA {method} {template}",
            client=True,
            attributes={
                "http.request.method": method,
                "url.template": template,
                "server.address": httpx.URL(self.api_url).host or None,
                "openfga.store_id": self.store_id,
            },
        ) as span:
            return await self._traced_request(
                method,
                path,
                json,
                span,
                idempotent=idempotent,
                timeout=timeout,
                retry_read_timeouts=retry_read_timeouts,
            )

    async def _traced_request(
        self,
        method: str,
        path: str,
        json: dict | None,
        span,
        *,
        idempotent: bool,
        timeout: float | None,
        retry_read_timeouts: bool,
    ) -> dict:
        if idempotent:
            retryable: tuple[type[Exception], ...] = (
                (*_IDEMPOTENT_RETRYABLE, _RetryableStatus)
                if retry_read_timeouts
                else (*_NEVER_SENT, _RetryableStatus)
            )
        else:
            retryable = _NEVER_SENT

        attempts = 0

        async def attempt() -> httpx.Response:
            nonlocal attempts
            attempts += 1
            kwargs: dict = {"json": json}
            if timeout is not None:
                kwargs["timeout"] = timeout
            # DX3-20: W3C trace context, so OpenFGA's spans join the trace.
            headers = inject_trace_context({})
            if headers:
                kwargs["headers"] = headers
            response = await self._client.request(method, path, **kwargs)
            span.set_attribute("http.response.status_code", response.status_code)
            span.set_attribute("py_authz.retries", attempts - 1)
            if idempotent and response.status_code in _RETRYABLE_STATUSES:
                raise _RetryableStatus(response)
            return response

        try:
            try:
                response = await retry_async(
                    attempt, retryable=retryable, max_retries=self.max_retries
                )
            except _RetryableStatus as exc:
                response = exc.response  # retries exhausted — classify below
            response.raise_for_status()
            try:
                return response.json()
            except ValueError:
                # A successful DELETE typically has no body (204 No
                # Content) — `.json()` raises `json.JSONDecodeError`
                # (a `ValueError`) on it.
                return {}
        except httpx.TimeoutException as exc:
            raise ServiceTimeout(
                f"OpenFGA {method} {path} timed out", service="openfga", cause=exc
            ) from exc
        except httpx.ConnectError as exc:
            raise ServiceUnavailable(
                f"Unable to connect to OpenFGA for {method} {path}", service="openfga", cause=exc
            ) from exc
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status in _REJECTED_STATUSES:
                detail = _error_message(exc.response)
                raise UpstreamRequestRejected(
                    f"OpenFGA rejected {method} {path}: {status}"
                    + (f" — {detail}" if detail else ""),
                    status_code=status,
                    detail=detail,
                ) from exc
            raise ExternalServiceError(
                f"OpenFGA API error: {status}", service="openfga", cause=exc
            ) from exc
        except Exception as exc:
            # Catch-all: an unexpected non-httpx failure (e.g. a malformed
            # response body) is still classified as an
            # `ExternalServiceError` instead of propagating raw and
            # bypassing the CLI's exit-code mapping / the FastAPI
            # adapter's fail-open/fail-closed handling.
            raise ExternalServiceError(
                f"Unexpected error during OpenFGA {method} {path}", service="openfga", cause=exc
            ) from exc

    async def _get(self, path: str) -> dict:
        return await self._request("GET", path, idempotent=True)

    async def _post(self, path: str, json: dict) -> dict:
        """Read-only POST (check/list/read). Writes use `_request(...,
        idempotent=...)` directly so their retry policy is explicit."""
        return await self._request("POST", path, json=json, idempotent=True)

    async def get_latest_model(self) -> dict | None:
        """
        Fetch latest authorization model from OpenFGA.

        Returns:
            dict or None
        """
        # `page_size=1` (REL3-17): only the newest model is needed, but this
        # used to fetch a full page on every sync, dry run and health probe.
        res = await self._get(f"/stores/{self.store_id}/authorization-models?page_size=1")

        models = res.get("authorization_models", [])

        if not models:
            return None

        # Latest is first (OpenFGA returns descending)
        return models[0]

    async def create_store(self, name: str) -> str:
        """
        Create a new OpenFGA store.

        Returns:
            str: store_id
        """
        # Not idempotent: a retried create after a read timeout would make
        # a second, orphaned store (REL3-6).
        res = await self._request("POST", "/stores", json={"name": name}, idempotent=False)

        return res["id"]

    async def delete_store(self, store_id: str) -> None:
        """
        Delete an OpenFGA store.

        Added for ARCH2-8: `TenantManager.provision()` previously had no
        way to clean up the real OpenFGA store it had just created if a
        later step (model sync, persisting the mapping) failed —
        orphaning it permanently.
        """
        try:
            await self._request("DELETE", f"/stores/{store_id}", idempotent=True)
        except UpstreamRequestRejected as exc:
            # Already gone (e.g. a retried delete whose first attempt
            # succeeded): the desired end state holds.
            if exc.status_code != 404:
                raise

    async def ping(self) -> None:
        """OpenFGA's own `GET /healthz` — reachability only, no store
        needed. Raises on failure. Intended for readiness probes; build
        the client with `max_retries=0` and a short `timeout` for that, so
        a probe can't take several seconds of retries (REL3-7)."""
        await self._request("GET", "/healthz", idempotent=True)

    async def write_authorization_model(self, model: dict) -> dict:
        """Upload a new authorization model version (`POST
        /authorization-models`). Not retried after a read timeout — a
        repeat would just create a redundant duplicate version."""
        return await self._request(
            "POST",
            f"/stores/{self.store_id}/authorization-models",
            json=model,
            idempotent=False,
        )

    async def aclose(self) -> None:
        if not self._owns_client:
            return
        await self._client.aclose()
        close_auth = getattr(self.auth, "aclose", None)
        if close_auth is not None:
            await close_auth()

    def _tuple(self, user: str, relation: str, object: str) -> dict:
        return {
            "user": user,
            "relation": relation,
            "object": object,
        }

    async def list_objects(
        self,
        user: str,
        relation: str,
        type: str,
        *,
        contextual_tuples: list[dict] | None = None,
        context: dict | None = None,
        consistency: Consistency | None = None,
    ) -> list[str]:
        """
        Return all objects of a given type the user has the relation on.

        This is the inverse of `check`: instead of asking "can user X do Y on
        object Z?", it asks "which objects of type T can user X do Y on?".

        Args:
            user: User identifier (e.g., "user:123").
            relation: Relation/action (e.g., "viewer").
            type: Resource type to enumerate (e.g., "document").
            contextual_tuples: Optional per-request tuples.
            context: Optional ABAC context for conditions.

        Returns:
            list[str]: Object strings in the form "<type>:<id>".
        """
        payload: dict = {
            "type": type,
            "relation": relation,
            "user": user,
            "authorization_model_id": self.model_id,
        }

        if contextual_tuples:
            payload["contextual_tuples"] = {"tuple_keys": contextual_tuples}

        if context:
            payload["context"] = context
        self._with_consistency(payload, consistency)

        res = await self._request(
            "POST",
            f"/stores/{self.store_id}/list-objects",
            json=payload,
            idempotent=True,
            timeout=self.list_objects_timeout,
            retry_read_timeouts=False,
        )

        return list(res.get("objects", []))

    async def list_users(
        self,
        object: str,
        relation: str,
        user_filters: list[str],
        *,
        contextual_tuples: list[dict] | None = None,
        context: dict | None = None,
        consistency: Consistency | None = None,
    ) -> list[str]:
        """
        Who holds `relation` on `object`, via `POST /list-users` (DX3-19).
        Unlike `read_tuples`, this follows the model (inheritance, parent
        relations, usersets).

        Args:
            object: e.g. `"document:roadmap"`.
            relation: e.g. `"viewer"`.
            user_filters: subject types to return, e.g. `["user"]` or
                `["group#member"]`.

        Returns:
            Subject strings: `"user:alice"`, `"group:eng#member"`, or
            `"user:*"` for a public wildcard grant.
        """
        type_name, _, object_id = object.partition(":")
        payload: dict = {
            "object": {"type": type_name, "id": object_id},
            "relation": relation,
            "user_filters": [_user_filter(spec) for spec in user_filters],
            "authorization_model_id": self.model_id,
        }
        if contextual_tuples:
            payload["contextual_tuples"] = contextual_tuples
        if context:
            payload["context"] = context
        self._with_consistency(payload, consistency)
        res = await self._request(
            "POST",
            f"/stores/{self.store_id}/list-users",
            json=payload,
            idempotent=True,
            timeout=self.list_objects_timeout,
            retry_read_timeouts=False,
        )
        return [_subject_string(u) for u in res.get("users", [])]

    async def expand(
        self,
        relation: str,
        object: str,
        *,
        contextual_tuples: list[dict] | None = None,
        consistency: Consistency | None = None,
    ) -> dict:
        """
        OpenFGA `/expand`: one level of the userset tree for
        `object#relation` (direct users, plus `computed`/`tupleToUserset`
        references to expand in turn). Returns the response's
        `tree.root` node, or `{}` when OpenFGA returns no tree.
        """
        payload: dict = {
            "tuple_key": {"relation": relation, "object": object},
            "authorization_model_id": self.model_id,
        }
        if contextual_tuples:
            payload["contextual_tuples"] = {"tuple_keys": contextual_tuples}
        self._with_consistency(payload, consistency)
        data = await self._request(
            "POST", f"/stores/{self.store_id}/expand", json=payload, idempotent=True
        )
        return (data.get("tree") or {}).get("root") or {}

    async def explain(
        self,
        user: str,
        relation: str,
        object: str,
        *,
        contextual_tuples: list[dict] | None = None,
        context: dict | None = None,
    ) -> dict | None:
        """
        Find the route through which `user` holds `relation` on `object`
        by walking `/expand` trees (ARCH3-8) — see
        `py_authz.clients.expand_path` for the format and limits.

        Returns `{"path": [...]}` when a route is found, else `None`.
        `context` is accepted for signature compatibility but `/expand`
        doesn't evaluate conditions, so it isn't sent.
        """
        del context  # /expand has no condition evaluation

        async def _expand(rel: str, obj: str) -> dict:
            return await self.expand(rel, obj, contextual_tuples=contextual_tuples)

        path = await find_path(_expand, user, relation, object)
        return {"path": path} if path else None

    async def read_tuples(
        self,
        *,
        user: str | None = None,
        relation: str | None = None,
        object: str | None = None,
        page_size: int | None = None,
        continuation_token: str | None = None,
        consistency: Consistency | None = None,
    ) -> dict:
        """
        Read relationship tuples matching a (partial) filter, via
        OpenFGA's `POST /stores/{id}/read`.

        This is the inverse of `check()`/`list_objects()`: those answer
        "can/does user X hold relation Y on object Z", this answers "what
        tuples actually exist" — e.g. "who has `viewer` on
        `document:roadmap`" (`relation`+`object`, no `user`) or "what does
        `user:alice` hold, full stop" (`user` only). At least one of
        `user`/`relation`/`object` should normally be given — OpenFGA
        accepts an empty filter too, but that means "every tuple in the
        store" and is rarely what a caller actually wants.

        Args:
            user: Restrict to tuples for this user (e.g. "user:alice").
            relation: Restrict to tuples with this relation.
            object: Restrict to tuples on this object (e.g.
                "document:roadmap"), or just a type ("document:") to
                match every object of that type.
            page_size: Max tuples to return in this page (OpenFGA's own
                default/cap applies if omitted).
            continuation_token: Resume a previous call's next page — pass
                back the `continuation_token` from that call's result.

        Returns:
            dict: `{"tuples": [{"user", "relation", "object",
            "timestamp"}, ...], "continuation_token": str | None}`. A
            conditional tuple also has `condition` (its `name` and
            `context`). An
            empty/`None` `continuation_token` means there are no more
            pages.
        """
        tuple_key = {
            k: v
            for k, v in {"user": user, "relation": relation, "object": object}.items()
            if v is not None
        }

        payload: dict = {}
        if tuple_key:
            payload["tuple_key"] = tuple_key
        if page_size:
            payload["page_size"] = page_size
        if continuation_token:
            payload["continuation_token"] = continuation_token
        self._with_consistency(payload, consistency)

        res = await self._post(f"/stores/{self.store_id}/read", json=payload)

        tuples = [
            {
                "user": t["key"]["user"],
                "relation": t["key"]["relation"],
                "object": t["key"]["object"],
                "timestamp": t.get("timestamp"),
                **({"condition": t["key"]["condition"]} if t["key"].get("condition") else {}),
            }
            for t in res.get("tuples", [])
        ]

        return {
            "tuples": tuples,
            "continuation_token": res.get("continuation_token") or None,
        }

    async def read_changes(
        self,
        *,
        type: str | None = None,
        page_size: int | None = None,
        continuation_token: str | None = None,
        start_time: str | None = None,
    ) -> dict:
        """
        Tuple writes and deletes in order, via `GET /changes` (DX3-19) —
        e.g. to invalidate cached decisions for tuples another system
        wrote (`Authz.invalidate_from_changes`).

        Args:
            type: only changes on objects of this type.
            page_size: max changes per page.
            continuation_token: resume after a previous page.
            start_time: RFC 3339 timestamp to start from (ignored by
                OpenFGA when a `continuation_token` is given).

        Returns:
            `{"changes": [{"operation": "write"|"delete", "user",
            "relation", "object", "timestamp"}], "continuation_token":
            str | None}`. OpenFGA returns a token even on the last page;
            keep it and pass it next time to see only newer changes.
        """
        params = {
            k: v
            for k, v in {
                "type": type,
                "page_size": page_size,
                "continuation_token": continuation_token,
                "start_time": start_time,
            }.items()
            if v
        }
        query = f"?{httpx.QueryParams(params)}" if params else ""
        res = await self._get(f"/stores/{self.store_id}/changes{query}")
        changes = [
            {
                "operation": (
                    "delete" if c.get("operation") == "TUPLE_OPERATION_DELETE" else "write"
                ),
                "user": c["tuple_key"]["user"],
                "relation": c["tuple_key"]["relation"],
                "object": c["tuple_key"]["object"],
                "timestamp": c.get("timestamp"),
            }
            for c in res.get("changes", [])
        ]
        return {"changes": changes, "continuation_token": res.get("continuation_token") or None}

    async def write_tuples(
        self,
        writes: list[dict],
        deletes: list[dict] | None = None,
    ) -> None:
        """
        Write and/or delete tuples in OpenFGA.

        Args:
            writes: list of tuple dicts
            deletes: optional list of tuple dicts

        OpenFGA caps a single Write request at `_MAX_TUPLES_PER_WRITE`
        combined tuple operations (writes + deletes together) — a bulk
        grant/revoke over that (seeding a new tenant, an org-wide role
        change) is chunked into multiple sequential Write requests instead
        of hitting an opaque 400 from OpenFGA. Each chunk is its own
        atomic Write call, but the operation as a whole is NOT atomic
        across chunks — if a later chunk fails, earlier chunks have
        already been applied. Callers needing all-or-nothing semantics
        over more than `_MAX_TUPLES_PER_WRITE` tuples must handle that
        themselves (e.g. retry/compensate); OpenFGA itself offers no
        larger-than-one-request transaction to fall back on either.
        """
        deletes = deletes or []

        for write_batch, delete_batch in _chunk_tuple_operations(
            writes, deletes, _MAX_TUPLES_PER_WRITE
        ):
            payload: dict = {}

            if write_batch:
                payload["writes"] = {"tuple_keys": write_batch}
                if self.idempotent_writes:
                    payload["writes"]["on_duplicate"] = "ignore"

            if delete_batch:
                payload["deletes"] = {"tuple_keys": delete_batch}
                if self.idempotent_writes:
                    payload["deletes"]["on_missing"] = "ignore"

            await self._request(
                "POST",
                f"/stores/{self.store_id}/write",
                json=payload,
                idempotent=self.idempotent_writes,
            )


class OpenFGAConnection:
    """
    One OpenFGA server: a shared connection pool plus credentials,
    timeouts and retry policy (ARCH3-11).

    Build one per OpenFGA server and process, hand it to
    `MultiTenantAuthz`, `TenantManager`, `MigrationManager` and
    `ModelLifecycle`, and get per-store clients from `client()`. Those
    clients are lightweight views over the shared pool: they cost nothing
    to create and their `aclose()` is a no-op, so evicting a tenant can't
    close a pool another request is using. Close the connection itself
    once, at shutdown (`await conn.aclose()` or `async with`).

    Before this, every tenant got its own `httpx` pool (up to
    `max_cached_tenants` of them), multi-tenant code had no way to set
    credentials, timeouts or retries, and LRU eviction closed an `Authz` a
    concurrent request still held.

    Args are `OpenFGAClient`'s, minus the per-store ones. Credentials:
    `api_token` for a preshared key, or `auth` for anything else (see
    `py_authz.clients.openfga_auth`).
    """

    def __init__(
        self,
        api_url: str,
        *,
        api_token: str | None = None,
        auth: httpx.Auth | None = None,
        timeout: float = 2.0,
        max_retries: int = 2,
        idempotent_writes: bool = True,
        list_objects_timeout: float = 10.0,
        list_objects_max_results: int | None = 1000,
        http_client: httpx.AsyncClient | None = None,
        consistency: Consistency | None = None,
    ):
        self._root = OpenFGAClient(
            api_url,
            None,
            None,
            timeout=timeout,
            max_retries=max_retries,
            http_client=http_client,
            idempotent_writes=idempotent_writes,
            list_objects_timeout=list_objects_timeout,
            list_objects_max_results=list_objects_max_results,
            api_token=api_token,
            auth=auth,
            consistency=consistency,
        )

    @property
    def api_url(self) -> str:
        return self._root.api_url

    @property
    def authenticated(self) -> bool:
        """Whether requests carry OpenFGA credentials."""
        return self._root.authenticated

    def client(self, store_id: str | None = None, model_id: str | None = None) -> OpenFGAClient:
        """A client for `store_id` sharing this connection's pool (see `with_store`)."""
        return self._root.with_store(store_id, model_id)

    async def ping(self) -> None:
        """OpenFGA `GET /healthz` over this connection."""
        await self._root.ping()

    async def aclose(self) -> None:
        """Close the shared pool (and the token client, if any)."""
        await self._root.aclose()

    async def __aenter__(self) -> "OpenFGAConnection":
        return self

    async def __aexit__(self, *exc_info) -> None:
        await self.aclose()

    def __repr__(self) -> str:
        return f"OpenFGAConnection({self.api_url!r}, authenticated={self.authenticated})"


def _error_message(response: httpx.Response) -> str | None:
    try:
        body = response.json()
    except ValueError:
        return None
    if isinstance(body, dict):
        message = body.get("message")
        return str(message) if message else None
    return None
