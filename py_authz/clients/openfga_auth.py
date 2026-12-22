"""
Authentication for OpenFGA's HTTP API (SEC3-5).

OpenFGA supports two authn methods besides "none":

- **Preshared key** (`OPENFGA_AUTHN_METHOD=preshared`): every request
  carries `Authorization: Bearer <key>`. Use `PresharedKeyAuth`, or just
  pass `api_token=` to `OpenFGAConnection`/`OpenFGAClient`.
- **OIDC** (`OPENFGA_AUTHN_METHOD=oidc`): every request carries an access
  token from your identity provider, obtained with the OAuth2
  client-credentials grant. Use `ClientCredentialsAuth`; it fetches a
  token, caches it until shortly before it expires, and refreshes it once
  (and retries the request) if OpenFGA answers 401.

Both are `httpx.Auth` implementations, so either goes straight into the
`auth=` parameter of `OpenFGAConnection`/`OpenFGAClient`. Async only:
py-authz's clients are async, and the sync `SyncAuthz` runs them on a
background event loop.
"""

import asyncio
import os
import time
from collections.abc import AsyncGenerator, Generator
from dataclasses import dataclass, field

import httpx

from py_authz.core.exceptions import ConfigurationError, ExternalServiceError

#: Refresh a cached token this many seconds before it expires, so a
#: request never goes out with a token that lapses in transit.
_EXPIRY_LEEWAY_SECONDS = 30.0

#: Used when the token response has no `expires_in`.
_DEFAULT_TOKEN_LIFETIME_SECONDS = 300.0


class PresharedKeyAuth(httpx.Auth):
    """`Authorization: Bearer <key>` on every request (OpenFGA preshared-key authn)."""

    def __init__(self, key: str):
        if not key:
            raise ConfigurationError("OpenFGA preshared key must not be empty")
        self._header = f"Bearer {key}"

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = self._header
        yield request

    def __repr__(self) -> str:  # never print the key
        return "PresharedKeyAuth(key=***)"


class ClientCredentialsAuth(httpx.Auth):
    """
    OAuth2 client-credentials tokens for OpenFGA's OIDC authn.

    Args:
        token_url: The identity provider's token endpoint (e.g.
            `https://idp.example.com/realms/x/protocol/openid-connect/token`).
        client_id, client_secret: The confidential client py-authz
            authenticates as.
        audience: Optional `audience` form field (Auth0 and similar need
            it; it must match OpenFGA's `OPENFGA_AUTHN_OIDC_AUDIENCE`).
        scope: Optional space-separated scopes.
        timeout: Timeout for the token request, in seconds.
        target: The API the token is for, named in errors. The Keycloak
            admin client reuses this class (CP-20).
        http_client: Optional client for the token request (tests). When
            omitted, one is created and closed by `aclose()`.
    """

    def __init__(
        self,
        *,
        token_url: str,
        client_id: str,
        client_secret: str,
        audience: str | None = None,
        scope: str | None = None,
        timeout: float = 5.0,
        target: str = "OpenFGA",
        http_client: httpx.AsyncClient | None = None,
    ):
        if not (token_url and client_id and client_secret):
            raise ConfigurationError(
                "ClientCredentialsAuth needs token_url, client_id and client_secret"
            )
        self.token_url = token_url
        self.client_id = client_id
        self._client_secret = client_secret
        self.audience = audience
        self.scope = scope
        self._target = target
        self._owns_http_client = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=timeout)
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = asyncio.Lock()

    def sync_auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        raise RuntimeError("ClientCredentialsAuth only supports async clients")

    async def async_auth_flow(
        self, request: httpx.Request
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        token = await self._get_token()
        request.headers["Authorization"] = f"Bearer {token}"
        response = yield request
        if response.status_code == 401:
            # The token may have been revoked or the IdP rotated keys:
            # fetch a fresh one and try exactly once more.
            token = await self._get_token(stale=token)
            request.headers["Authorization"] = f"Bearer {token}"
            yield request

    async def _get_token(self, *, stale: str | None = None) -> str:
        async with self._lock:
            fresh = self._token is not None and time.monotonic() < self._expires_at
            # `stale`: the caller saw this token rejected. Another task may
            # already have replaced it while we waited for the lock.
            if fresh and self._token != stale:
                return self._token  # type: ignore[return-value]
            await self._fetch()
            return self._token  # type: ignore[return-value]

    async def _fetch(self) -> None:
        form = {
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self._client_secret,
        }
        if self.audience:
            form["audience"] = self.audience
        if self.scope:
            form["scope"] = self.scope
        try:
            response = await self._http.post(self.token_url, data=form)
            response.raise_for_status()
            body = response.json()
            token = body["access_token"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            # The error text never includes the form (it holds the secret).
            raise ExternalServiceError(
                f"Failed to obtain an access token for {self._target} from the identity provider",
                service=f"{self._target.lower()}-auth",
                cause=exc,
            ) from exc
        lifetime = float(body.get("expires_in") or _DEFAULT_TOKEN_LIFETIME_SECONDS)
        self._token = token
        self._expires_at = time.monotonic() + max(lifetime - _EXPIRY_LEEWAY_SECONDS, 0.0)

    async def aclose(self) -> None:
        if self._owns_http_client:
            await self._http.aclose()

    def __repr__(self) -> str:
        return f"ClientCredentialsAuth(token_url={self.token_url!r}, client_id={self.client_id!r})"


@dataclass(frozen=True)
class OpenFGACredentials:
    """
    OpenFGA credentials as plain configuration, e.g. read from the
    environment, turned into an `httpx.Auth` by `build_auth()`.

    Set `api_token` for a preshared key, or `client_id`, `client_secret`
    and `token_url` (plus `audience`/`scope` as your IdP needs) for OIDC
    client credentials. Nothing set means unauthenticated.
    """

    api_token: str | None = None
    client_id: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    token_url: str | None = None
    audience: str | None = None
    scope: str | None = None

    @property
    def configured(self) -> bool:
        return bool(self.api_token or self.client_id)

    def build_auth(self) -> httpx.Auth | None:
        """The matching `httpx.Auth`, or `None` when nothing is configured.

        Raises:
            ConfigurationError: both methods configured, or client
                credentials incomplete.
        """
        if self.api_token and self.client_id:
            raise ConfigurationError(
                "Configure either an OpenFGA api token or client credentials, not both"
            )
        if self.api_token:
            return PresharedKeyAuth(self.api_token)
        if self.client_id:
            if not (self.client_secret and self.token_url):
                raise ConfigurationError(
                    "OpenFGA client credentials need a client secret and a token URL"
                )
            return ClientCredentialsAuth(
                token_url=self.token_url,
                client_id=self.client_id,
                client_secret=self.client_secret,
                audience=self.audience,
                scope=self.scope,
            )
        return None

    @classmethod
    def from_env(cls, prefix: str = "FGA_") -> "OpenFGACredentials":
        """Read `<prefix>API_TOKEN`, `<prefix>CLIENT_ID`,
        `<prefix>CLIENT_SECRET`, `<prefix>TOKEN_URL`, `<prefix>API_AUDIENCE`
        and `<prefix>API_SCOPES` (empty values count as unset)."""

        def env(name: str) -> str | None:
            return os.environ.get(f"{prefix}{name}") or None

        return cls(
            api_token=env("API_TOKEN"),
            client_id=env("CLIENT_ID"),
            client_secret=env("CLIENT_SECRET"),
            token_url=env("TOKEN_URL"),
            audience=env("API_AUDIENCE"),
            scope=env("API_SCOPES"),
        )
