# py-authz control panel

The Next.js frontend for [`py_authz.control_plane`](../py_authz/control_plane/) — the optional HTTP
management API for operating a py-authz deployment. See
[`../docs/control_plane.md`](../docs/control_plane.md) for the full walkthrough (standing up the dev
stack, creating the RBAC store, break-glass bootstrap) — this file only covers the frontend itself.

## Architecture

- **Next.js App Router**, TypeScript, Tailwind v4, shadcn/ui (Base UI primitives).
- **BFF (Backend-for-Frontend) session pattern**: the browser holds exactly one httpOnly,
  AES-256-GCM-encrypted session cookie (`lib/session.ts`, `lib/crypto.ts`) — never a raw OIDC token.
  The Next.js *server* (Route Handlers, Server Components, Server Actions) decrypts it and attaches
  `Authorization: Bearer <token>` when calling the control-plane API (`lib/api.ts`). Client JS never
  sees a bearer token or talks to the control-plane API directly.
- **Auth flow**: `/api/auth/login` (redirect to Keycloak, PKCE) → `/api/auth/callback` (exchange code,
  set session cookie) → `POST /api/auth/logout` (same-origin only: revoke the
  refresh token, clear the cookie, end the IdP session). Sessions also carry a
  sealed `issuedAt`, so the 8-hour lifetime is enforced server-side. Security
  headers (CSP with `frame-ancestors 'none'`, etc.) are set per request in
  `proxy.ts`. See `lib/oidc.ts`, `lib/session.ts`, `lib/security-headers.ts`.
- **Route gating**: `proxy.ts` (Next.js 16's renamed `middleware.ts`) does a cheap, optimistic
  cookie-presence check before render; `(app)/layout.tsx` does the real check — a valid/refreshable
  session *and* a successful `GET /auth/me` against the control-plane API. Nav items are further
  gated by the operator's system role (`lib/rbac.ts`), but that's UI convenience only — every route
  re-checks authorization server-side regardless.
- **Mutations** go through Server Actions (`lib/actions.ts`), not client-side `fetch` — each one calls
  the control-plane API server-side and revalidates the relevant page.
- **Time-outs**: the panel gives up on the API after 10 seconds when reading and 60 when changing
  something, and says so on the page. Operator and service-account names are kept for a minute
  (`lib/name-cache.ts`).
- **Types** in `lib/api-schema/` are generated from the API's OpenAPI schema (`make openapi`). Don't
  edit them.

## Running it

You need Node 26, pnpm 12, Docker and [`uv`](https://github.com/astral-sh/uv). From the repo root:

```bash
make setup      # once: dependencies and Playwright's browser
make dev        # services, API and panel, with demo data
```

Open `http://localhost:3001`. Everyone's password is their username,
and `make otp` prints the 2FA code (or the key to add to your own
authenticator app):

| Sign in as | To see |
| --- | --- |
| `alice` | everything (`system#owner`) |
| `grace`, `omar`, `nadia` | the panel as an admin, operator and auditor |
| `bob` | what someone with no role is told |
| `newcomer` | Keycloak's first sign-in: setting up an authenticator, then a password |

The demo has its own Keycloak realm, database and OpenFGA stores, so your
`.env`, `.env.local` and other data aren't used or changed. It stays
between runs; `make dev-reset` deletes it. If a port is taken:
`make dev DEV_API_PORT=8020 DEV_PANEL_PORT=3002`. The data comes from
`scripts/seed_demo.py`, which works through the API and refuses any
address that isn't on this machine.

### With your own configuration

```bash
pnpm install
cp .env.local.example .env.local   # then fill in the values — see docs/control_plane.md
pnpm dev                            # http://localhost:3001
```

Requires the control-plane API running (`docs/control_plane.md` §6) and the dev stack
(`docker compose up -d openfga keycloak redis postgres` from the repo root).

```bash
pnpm build      # production build
pnpm lint       # eslint
pnpm typecheck  # next typegen + tsc --noEmit
pnpm test       # vitest (lib/ + route handlers)
```

End-to-end tests (`e2e/`, Playwright) run a production build against the real API, Keycloak and
OpenFGA. From the repo root:

```bash
make services-up
make panel-e2e                       # or: make panel-e2e ARGS="-g 'full template'"
make panel-e2e-watch                 # the same, in a browser you can follow
```

They cover Keycloak's sign-in pages too, whose look comes from `docker/keycloak/themes/py-authz`.

`e2e/run.py` creates a throwaway realm, OpenFGA stores and database, and deletes them afterwards. On
failure, traces and both servers' logs are in `test-results/`.

`e2e/ui.spec.ts` seeds the same demo data and checks every screen with axe
in light and dark mode, and at phone width.

## Look and feel

- **Colours** are tokens in `src/app/globals.css`. One accent (petrol) marks
  primary actions, selection and focus; green, amber, red and blue only ever
  mean a status. Use `text-success`, `bg-destructive` and so on, never a
  Tailwind palette colour. Keycloak's theme repeats the values: change both.
- **Buttons.** One filled button per form. What opens a confirmation for
  something destructive is `destructive-outline`; the button that then does
  it is `destructive`. Use `pending` while it runs. Navigation is a
  `LinkButton`, a download an `AnchorButton`.
- **Anything hard to undo** goes through `ConfirmDialog`.
- **Tables** use `DataTable`, which stacks rows on phones. Times use
  `Timestamp` (the viewer's time zone), people `PrincipalName`.

## Project layout

```
src/
├── app/
│   ├── api/auth/{login,callback,logout}/      # OIDC flow (server-only)
│   ├── api/export/audit-logs/                 # CSV/JSON download
│   ├── api/onboarding/{template,jobs/[jobId]}/  # template download, job polling
│   ├── api/migrations/[jobId]/                # job polling
│   ├── api/roles/, api/tenants/[tenantId]/tuples/  # lists the browser reloads
│   ├── login/
│   └── (app)/                                 # protected route group (no URL segment)
│       ├── layout.tsx                         # real auth check + nav
│       ├── dashboard/, tenants/, onboarding/, models/, migrations/
│       └── service-accounts/, operators/, audit/, explorer/, cache/
├── components/
│   ├── ui/                                    # shadcn-generated primitives
│   └── app/                                   # DataTable, ConfirmDialog, SecretRevealOnce, ...
├── lib/
│   ├── session.ts, crypto.ts, oidc.ts         # BFF session
│   ├── security-headers.ts                    # CSP and the rest
│   ├── api.ts, actions.ts                     # control-plane API client + Server Actions
│   ├── api-schema/, types.ts                  # generated API types, and names for them
│   ├── operators.ts, name-cache.ts            # names for operators and service accounts
│   ├── errors.ts, error-messages.ts           # API errors, and what the user is told
│   └── rbac.ts                                # role-chain helper
└── proxy.ts                                   # optimistic route gate, security headers
e2e/                                           # Playwright tests and their throwaway stack
openapi.json, openapi-ts.config.ts             # the API's schema and the type generator
```
