"""
Write the control-plane API's OpenAPI schema to a file (ARCH3-18).

The control panel generates its TypeScript types from this file
(`pnpm gen:types`), so the panel's view of every response shape comes
from the routes' `response_model`s instead of a hand-kept mirror.
`make openapi-check` (run in CI) fails if the committed file is stale.

Builds the app without running its lifespan, so no database, Redis or
OpenFGA is needed.

    uv run python scripts/export_openapi.py control-panel/openapi.json
"""

import json
import sys
from pathlib import Path

from py_authz.control_plane.app import create_app
from py_authz.control_plane.settings import ControlPlaneSettings


def build_schema() -> dict:
    settings = ControlPlaneSettings(
        fga_api_url="http://openfga",
        rbac_fga_api_url="http://openfga",
        rbac_fga_store_id="rbac",
        expose_docs=True,
    )
    return create_app(settings).openapi()


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: export_openapi.py <output.json>", file=sys.stderr)
        return 2
    rendered = json.dumps(build_schema(), indent=2, sort_keys=True) + "\n"
    Path(argv[1]).write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
