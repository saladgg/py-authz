"""
The current 2FA code of the development accounts.

    make otp

`docker/keycloak/realm.json` gives `alice` an authenticator whose secret is
public, so scripts and tests can sign in; `scripts/local_realm.py` gives it
to the demo operators too. Never use that secret for a real account.
"""

import base64
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path

REALM_FILE = Path(__file__).resolve().parents[1] / "docker/keycloak/realm.json"
PERIOD = 30


def credential() -> dict:
    """The development authenticator, as Keycloak imports it."""
    users = json.loads(REALM_FILE.read_text())["users"]
    alice = next(user for user in users if user["username"] == "alice")
    return next(c for c in alice["credentials"] if c["type"] == "otp")


def secret() -> str:
    return json.loads(credential()["secretData"])["value"]


def code(key: str | None = None, at: float | None = None) -> str:
    """RFC 6238, with the realm's settings: SHA-1, 6 digits, 30 seconds."""
    step = int((time.time() if at is None else at) // PERIOD)
    digest = hmac.digest((key or secret()).encode(), step.to_bytes(8, "big"), hashlib.sha1)
    offset = digest[-1] & 0xF
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{number % 10**6:06d}"


if __name__ == "__main__":
    print(code())  # alone on stdout, for `$(python3 scripts/totp.py)`
    left = PERIOD - int(time.time()) % PERIOD
    key = base64.b32encode(secret().encode()).decode()
    print(f"Changes in {left} s. Or add this key to an authenticator app: {key}", file=sys.stderr)
