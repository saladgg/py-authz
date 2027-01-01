"""
Real Keycloak JWT validation, end to end.

Every other Keycloak test in the suite (`tests/adapters/test_keycloak.py`)
stubs or monkeypatches PyJWT/httpx entirely. This fetches a real token from
a real Keycloak realm via the direct-grant (Resource Owner Password)
flow and validates it through the unmodified `KeycloakJWTValidator` —
matching the credentials seeded by `docker/keycloak/realm.json`: client
`py-authz-demo`, user `alice`/`alice` and her development authenticator
(`scripts/totp.py`).
"""

import asyncio
import os
import time

import httpx
import pytest

from py_authz.adapters.keycloak import KeycloakJWTValidator
from py_authz.adapters.oidc import OIDCJWTValidator
from py_authz.core.exceptions import AuthenticationError

from .conftest import KEYCLOAK_AUDIENCE, KEYCLOAK_ISSUER, requires_keycloak

import totp  # isort: skip — in scripts/, which conftest puts on the path

KEYCLOAK_TEST_USER = os.environ.get("KEYCLOAK_TEST_USER", "alice")
KEYCLOAK_TEST_PASSWORD = os.environ.get("KEYCLOAK_TEST_PASSWORD", "alice")
KEYCLOAK_TEST_TOTP_SECRET = os.environ.get("KEYCLOAK_TEST_TOTP_SECRET")

_tokens: list[str] = []


async def _password_grant(**code: str) -> httpx.Response:
    async with httpx.AsyncClient() as client:
        return await client.post(
            f"{KEYCLOAK_ISSUER}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": KEYCLOAK_AUDIENCE,
                "username": KEYCLOAK_TEST_USER,
                "password": KEYCLOAK_TEST_PASSWORD,
                **code,
            },
        )


async def _fetch_token() -> str:
    """One token for the whole module: Keycloak takes each code only once."""
    if not _tokens:
        response = await _password_grant(totp=totp.code(KEYCLOAK_TEST_TOTP_SECRET))
        if response.status_code in (400, 401):  # an earlier run used this code
            await asyncio.sleep(totp.PERIOD - time.time() % totp.PERIOD + 1)
            response = await _password_grant(totp=totp.code(KEYCLOAK_TEST_TOTP_SECRET))
        response.raise_for_status()
        _tokens.append(response.json()["access_token"])
    return _tokens[0]


@requires_keycloak
@pytest.mark.asyncio
async def test_validate_accepts_a_real_keycloak_token():
    token = await _fetch_token()

    validator = KeycloakJWTValidator(issuer=KEYCLOAK_ISSUER, audience=KEYCLOAK_AUDIENCE)

    payload = await validator.validate(token)
    identity = validator.to_identity(payload)

    assert payload["preferred_username"] == KEYCLOAK_TEST_USER
    assert identity.id.startswith("user:")


@requires_keycloak
@pytest.mark.asyncio
async def test_validate_rejects_wrong_audience():
    token = await _fetch_token()

    validator = KeycloakJWTValidator(issuer=KEYCLOAK_ISSUER, audience="not-the-real-client")

    with pytest.raises(AuthenticationError):
        await validator.validate(token)


@requires_keycloak
@pytest.mark.asyncio
async def test_generic_oidc_validator_resolves_keycloak_via_discovery():
    """
    Regression test for SEC-2: the plain `OIDCJWTValidator` (no explicit
    `jwks_url`, unlike `KeycloakJWTValidator`) must resolve Keycloak's
    JWKS endpoint via real OIDC discovery
    (`{issuer}/.well-known/openid-configuration`) and validate a real
    token — proving the generic, non-Keycloak-specific path actually
    works against a real, standards-compliant provider, not just a mock.
    """
    token = await _fetch_token()

    validator = OIDCJWTValidator(issuer=KEYCLOAK_ISSUER, audience=KEYCLOAK_AUDIENCE)

    payload = await validator.validate(token)

    assert payload["preferred_username"] == KEYCLOAK_TEST_USER


@requires_keycloak
@pytest.mark.asyncio
async def test_a_real_keycloak_access_token_passes_the_hardened_checks():
    """SEC3-8: the recommended Keycloak settings (`expected_typ="Bearer"`,
    `allowed_azp=(<client>,)`) accept a real access token — and the
    required-claims default (`exp`/`iat`/`sub`) holds for Keycloak."""
    token = await _fetch_token()
    validator = OIDCJWTValidator(
        issuer=KEYCLOAK_ISSUER,
        audience=KEYCLOAK_AUDIENCE,
        expected_typ="Bearer",
        allowed_azp=(KEYCLOAK_AUDIENCE,),
    )

    payload = await validator.validate(token)

    assert payload["typ"] == "Bearer"

    wrong_azp = OIDCJWTValidator(
        issuer=KEYCLOAK_ISSUER, audience=KEYCLOAK_AUDIENCE, allowed_azp=("someone-else",)
    )
    with pytest.raises(AuthenticationError):
        await wrong_azp.validate(token)


@requires_keycloak
@pytest.mark.asyncio
async def test_a_password_without_a_code_gets_no_token():
    """Otherwise the token endpoint would be a way around 2FA.

    Last in the file, and it waits: another failed sign-in within a second of
    this one, such as a rerun using the same code, would lock alice out."""
    response = await _password_grant()
    await asyncio.sleep(1.1)

    assert response.status_code in (400, 401)  # 401 before Keycloak 26.6
    assert response.json()["error"] == "invalid_grant"
    assert "access_token" not in response.json()
