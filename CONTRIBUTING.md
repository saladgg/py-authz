# Contributing to py-authz

Thanks for considering a contribution. This document covers local setup,
conventions, and how changes get released — the day-to-day content that
used to live in the README's "Development" section.

## Setup

You need [`uv`](https://github.com/astral-sh/uv), which also installs Python
3.15, and Docker for the live and browser tests. The control panel needs Node 26
and pnpm 12.

```bash
make setup           # Python and panel dependencies, and Playwright's browser
make dev             # API + panel with demo data: http://localhost:3001, alice/alice
make otp             # the 2FA code it asks for
```

For the library alone, `make install-dev` is enough. `make help` lists every
target; these are the ones you'll use most:

```bash
make format          # ruff format + ruff check --fix
make lint            # ruff check + mypy
make test            # pytest with coverage
make test-py         # unit suite on Python 3.14; PY=3.12 (or 3.13, 3.15) for another
make check           # everything CI's lint-test job runs, in one shot
make test-integration  # start the docker-compose stack, run tests/live
make test-live       # rerun tests/live against an already-running stack
make panel-check     # everything CI's control-panel job runs
make panel-e2e       # Playwright against the real stack (needs make services-up)
make panel-e2e-watch # the same, in a browser you can follow
make check-all       # check + panel-check
```

After changing a control-plane route's request or response, run `make openapi`
and commit the files it writes; CI fails when they're stale.

Pre-commit hooks run `ruff` (lint, with `--fix`), `ruff format`,
`end-of-file-fixer`, `trailing-whitespace`, and `gitleaks` (secret
scanning) on commit. Install them once with `uv run pre-commit install`.

## Conventions

- Async-first — I/O methods are coroutines. `SyncAuthz` exposes them to
  synchronous code, so don't add separate sync versions.
- Line length 100, ruff rules `E, F, I, UP, B, C4, SIM, S` (`S` = bandit-equivalent; `make lint` runs `ruff check` + mypy).
- All custom exceptions inherit from `AuthzError` in
  [`core/exceptions.py`](py_authz/core/exceptions.py).
- Optional dependencies are loaded on-demand via
  [`utils/deps.py`](py_authz/utils/deps.py) with helpful `ImportError`
  messages.
- Public code is fully type-hinted; `mypy py_authz` must pass clean
  (`make lint`).

## Testing

```bash
# Full suite (mocked/unit — no external services needed). Fails below 100%
# coverage of py_authz/, branches included
make test

# Single file
uv run pytest tests/core/test_enforcement.py

# Single test
uv run pytest tests/core/test_enforcement.py -k "test_name"

# Against a real OpenFGA + Keycloak + Redis + Postgres stack (docker compose)
make test-integration
```

`tests/conftest.py` provides a `MockOpenFGAClient`, pre-built
`Identity`/`Resource` fixtures, and an `AuthzEngine` wired to an
in-memory cache for fast unit tests. `tests/live/` exercises the same
code paths against real infrastructure and is skip-gated when that
infrastructure isn't configured — see `make test-integration` above.

Changes to the control panel or Keycloak's sign-in pages need a Playwright test
in `control-panel/e2e/`.

## Submitting a change

1. Fork the repo and branch off `main`.
2. Make your change, with tests — a change to `py_authz/` with no
   accompanying test is the most common reason a PR gets asked for a
   revision.
3. If it can break or surprise an existing deployment, add it under
   "Unreleased" in [`docs/upgrading.md`](docs/upgrading.md).
4. Run `make format` and `make check` (and `make panel-check` if you touched
   the panel) before opening the PR; CI runs the same checks (plus `tests/live/`) on every
   push and pull request.
5. Use [Conventional Commits](https://www.conventionalcommits.org) for
   your commit messages/PR title — `feat:`/`fix:`/`perf:`/`refactor:`
   etc. This isn't just style: merges to `main` are released
   automatically via
   [`python-semantic-release`](https://python-semantic-release.readthedocs.io),
   and the commit type determines the version bump (`feat` → minor,
   `fix`/`perf`/`refactor` → patch, `docs`/`chore`/`build`/`ci`/`test`/`style`
   → no release).

## Reporting a security issue

Please don't open a public issue for a suspected vulnerability — see
[`SECURITY.md`](SECURITY.md) for how to report one privately.
