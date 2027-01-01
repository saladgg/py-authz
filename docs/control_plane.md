# Control-Plane API

A linear walkthrough for standing up `py_authz.control_plane` — the
optional HTTP management API for operating a py-authz deployment
(tenants, authorization models, migrations, audit trail, service
accounts, onboarding) against a fresh dev stack. The reasoning behind it is in
the original design, [`docs/todos/09_control_panel.md`](todos/09_control_panel.md).

This doc covers the **backend API** end to end, driven with `curl` so
every request/response is visible. Once it's running, the
**Next.js frontend** (`../control-panel/`) is the more pleasant way to
actually use it day to day — see [§8](#8-the-nextjs-frontend) and
[`../control-panel/README.md`](../control-panel/README.md). The runnable
half of the backend walkthrough below is
[`examples/14_control_plane_api.py`](../examples/14_control_plane_api.py).

**Just want to look around?** `make setup`, then `make dev`, starts
everything with demo data at `http://localhost:3001` (sign in as
`alice`/`alice` with the code from `make otp`); see
[`../control-panel/README.md`](../control-panel/README.md#running-it).
The steps below set up your own instead.

---

## 1. Install

Needs Python 3.12 to 3.15 (3.15 recommended, and what the reference image
runs) and the `control-plane` extra (FastAPI, Postgres, Redis, PyJWT,
argon2-cffi, PyYAML). To add it to your own project, see
[Installation](../README.md#installation). The steps below use a clone of the
repository and [`uv`](https://github.com/astral-sh/uv):

```bash
make venv
make install-dev   # already includes control-plane, via the `test`/`dev` groups
```

---

## 2. Start the dev stack

The control-plane API needs all four of OpenFGA, Postgres, Redis, and an
OIDC provider (Keycloak, bundled for dev). All four are in the repo's
`docker-compose.yml`:

```bash
docker compose up -d openfga keycloak redis postgres
curl http://localhost:8082/healthz          # OpenFGA
curl http://localhost:8081/realms/py-authz  # Keycloak realm (imported from docker/keycloak/realm.json)
```

| Service  | Host address                                              |
| -------- | ---------------------------------------------------------- |
| OpenFGA  | `http://localhost:8082`                                     |
| Keycloak | `http://localhost:8081` (realm `py-authz`, client `py-authz-demo`, user `alice`/`alice` plus a code from `make otp`) |
| Redis    | `redis://localhost:6380/0`                                   |
| Postgres | `postgres://py_authz:py_authz@localhost:5433/py_authz`        |

---

## 3. Create the RBAC store

The control-plane API syncs its own dogfooded RBAC model (`system`/`tenant`
types — see [`py_authz/control_plane/rbac_model.py`](../py_authz/control_plane/rbac_model.py))
into a **dedicated** OpenFGA store, separate from any tenant's. Create an
empty store for it once:

```bash
STORE_ID=$(curl -s -X POST http://localhost:8082/stores \
    -H "Content-Type: application/json" \
    -d '{"name": "py-authz-control-plane-rbac"}' | python3 -c "import sys, json; print(json.load(sys.stdin)['id'])")

echo "CONTROL_PLANE_FGA_STORE_ID=$STORE_ID"
```

`create_app()` syncs the RBAC model into this store automatically on
startup (idempotent — re-running the API doesn't re-upload it unless the
model itself changed), the same way `TenantManager.provision()` does for
a tenant's own store.

---

## 4. Configure the environment

The repo root's [`.env.example`](../.env.example) has every var below
(and every other optional one — cache/rate-limit tuning, a pinned model
id, ...) already grouped under "§3. Control-plane API", ready to
`cp .env.example .env` and fill in. The minimum to get running:

```bash
export FGA_API_URL=http://localhost:8082
export CONTROL_PLANE_FGA_STORE_ID=$STORE_ID
export CONTROL_PLANE_POSTGRES_DSN=postgres://py_authz:py_authz@localhost:5433/py_authz
export CONTROL_PLANE_REDIS_URL=redis://localhost:6380/0
export CONTROL_PLANE_OIDC_ISSUER=http://localhost:8081/realms/py-authz
export CONTROL_PLANE_OIDC_AUDIENCE=py-authz-demo
```

If OpenFGA requires authentication, set `FGA_API_TOKEN` (preshared key)
or `FGA_CLIENT_ID`/`FGA_CLIENT_SECRET`/`FGA_TOKEN_URL` (OIDC client
credentials, plus optional `FGA_API_AUDIENCE`/`FGA_API_SCOPES`). The RBAC
store reuses them unless you set its own under the `CONTROL_PLANE_FGA_`
prefix (same names).

> **Isolate the RBAC store.** The RBAC store decides who may operate the
> whole deployment. If it lives on the same OpenFGA server as tenant
> stores and that server is unauthenticated, anything that can reach
> OpenFGA can grant itself `system#owner`. Either turn on OpenFGA
> authentication, or point `CONTROL_PLANE_FGA_API_URL` at a separate,
> network-isolated OpenFGA, ideally with its own
> `CONTROL_PLANE_FGA_*` credentials. Until then, startup logs a
> `SECURITY:` warning. `CONTROL_PLANE_ALLOW_SHARED_UNAUTHENTICATED_FGA=true`
> silences it, which is acceptable only for local development.

The control plane opens **one** Postgres pool shared by every store and
the audit writer: `CONTROL_PLANE_PG_POOL_MIN_SIZE` (default 1) and
`CONTROL_PLANE_PG_POOL_MAX_SIZE` (default 10). It must fit under
Postgres's `max_connections`, next to whatever else uses that server.

By default the control plane applies pending schema migrations to
`CONTROL_PLANE_POSTGRES_DSN` on startup (`apply_schema()`: every table this
library needs, tenant/model/audit plus operators/service_accounts/
model_versions/control_plane_jobs). Each migration runs once and is
recorded in `schema_migrations`, under a Postgres advisory lock. In production, set
`CONTROL_PLANE_APPLY_SCHEMA=false` and run `py-authz db migrate --dsn ...`
as a deploy step instead; boot then only logs a warning if migrations are
pending. See
[`ControlPlaneSettings`](../py_authz/control_plane/settings.py)'s own
docstrings for every var's exact meaning/default (Redis is optional —
cache stats/invalidate routes 503 without it; `CONTROL_PLANE_MODEL_MODULE`
is only needed if you don't already import your model module some other
way, as this example does).

---

## 5. Break-glass: bootstrap the first operator

The dogfooded RBAC store starts with zero grants — nobody can call
anything yet, including granting the first role. Resolve this once by
naming the very first `system#owner` via an env var, consumed only while
the RBAC store has zero grants at all (see
[`bootstrap.py`](../py_authz/control_plane/bootstrap.py)):

```bash
TOKEN=$(curl -s -X POST http://localhost:8081/realms/py-authz/protocol/openid-connect/token \
    -d grant_type=password -d client_id=py-authz-demo -d username=alice -d password=alice \
    -d totp="$(python3 scripts/totp.py)" \
    | python3 -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

SUB=$(python3 -c "
import base64, json, sys
payload = '$TOKEN'.split('.')[1]
payload += '=' * (-len(payload) % 4)
print(json.loads(base64.urlsafe_b64decode(payload))['sub'])
")

export CONTROL_PLANE_BREAK_GLASS_SUBJECT=$SUB
```

The break-glass grant fires the first time this subject's token
authenticates against a running API — i.e. on the *first* `GET
/api/v1/auth/me` call below, not at startup.

---

## 6. Run the API

```bash
uv run uvicorn examples.14_control_plane_api:app --reload
```

(That example does one thing beyond `python -m py_authz.control_plane`:
it imports `examples/models.py` first, so `Document`/`Folder` are
registered and `GET /api/v1/models` has something to show — see
`ControlPlaneSettings.model_module`'s docstring for the equivalent via an
env var instead of a direct import.)

---

## 7. Drive the API

```bash
# Confirm the break-glass bootstrap landed you `system#owner`:
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/auth/me | python3 -m json.tool
# {"id": "user:<sub>", "email": "...", "kind": "operator", "scopes": null, "system_role": "owner"}

# Provision a tenant:
curl -s -X POST http://localhost:8000/api/v1/tenants \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"tenant_id": "acme-corp"}'

# List tenants:
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/tenants

# Creating a tenant makes you its `admin`. For tenants someone else created, a
# system role isn't enough: even a system#owner needs a role on the tenant to
# see its details, tuples or model history. An owner can grant themselves one
# with POST /operators/roles (below), which is recorded in the audit log.

# Create a service account (the secret is shown exactly once):
curl -s -X POST http://localhost:8000/api/v1/service-accounts \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"name": "ci-bot", "scopes": ["models:write", "tenants:read"]}'
# {"id": "sa_...", "name": "ci-bot", ..., "secret": "pasa_sa_....<random>"}

# A service account needs BOTH a scope and an RBAC role for a route to
# succeed. Scopes come from a closed list (py_authz/control_plane/scopes.py;
# an unknown one is a 422) and act as a ceiling; the role is granted like
# an operator's, but by account id with subject_kind=service_account:
curl -s -X POST http://localhost:8000/api/v1/operators/roles \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"subject": "sa_...", "subject_kind": "service_account",
         "scope": "tenant", "tenant_id": "acme-corp", "role": "admin"}'

# Use that secret as a bearer token — same routes, scope-checked first.
# Its principal is service_account:<id> (never its name, which can be
# reused after revoke):
curl -s -H "Authorization: Bearer pasa_sa_....<random>" http://localhost:8000/api/v1/auth/me

# Rotating or revoking an account requires holding every role it holds
# (system#owner always qualifies) — rotation hands you its secret.
# Revoking also deletes its role grants.

# Sync the currently-registered model to a tenant (dry-run first):
curl -s "http://localhost:8000/api/v1/models/sync?tenant_id=acme-corp&dry_run=true" \
    -X POST -H "Authorization: Bearer $TOKEN"
curl -s "http://localhost:8000/api/v1/models/sync?tenant_id=acme-corp" \
    -X POST -H "Authorization: Bearer $TOKEN"

# Audit trail:
curl -s -H "Authorization: Bearer $TOKEN" "http://localhost:8000/api/v1/audit-logs?limit=10"

# Probes (unauthenticated, unversioned):
curl -s http://localhost:8000/livez    # process alive — use for liveness
curl -s http://localhost:8000/readyz   # Postgres + Redis + OpenFGA; 503 if any is down
# /health is an alias of /readyz (it now returns 503, not 200, when degraded).
```

### Routes

All under `/api/v1`. Roles form a chain, so a higher one always satisfies a
lower one: `owner → admin → operator → auditor → viewer`. System roles don't
apply inside tenants, except where the table says so.

| Route | Needs |
| --- | --- |
| `GET /auth/me` | any valid credential |
| `GET /tenants` | `system#auditor` |
| `POST /tenants` | `system#operator` |
| `GET /tenants/{tenant_id}` | `tenant#auditor` |
| `DELETE /tenants/{tenant_id}` | `tenant#admin` or `system#owner` |
| `POST /tenants/{tenant_id}/provision` | `tenant#admin` |
| `GET /tenants/{tenant_id}/tuples` | `tenant#auditor` |
| `POST /tenants/{tenant_id}/grants`, `…/revokes` | `tenant#admin` |
| `GET /tenants/{tenant_id}/models/history` | `tenant#auditor` |
| `POST /tenants/{tenant_id}/models/rollback` | `tenant#admin` |
| `GET /models` | `system#viewer` |
| `POST /models/sync?tenant_id=` | `tenant#admin` |
| `GET /migrations`, `/migrations/{job_id}` | `system#auditor` |
| `POST /migrations` | `system#operator` |
| `/onboarding/template`, `/preview`, `/apply`, `/jobs`, `/jobs/{job_id}` | `system#operator`, and see [§9](#who-may-do-it) |
| `GET /service-accounts` | `system#auditor` |
| `POST /service-accounts`, `DELETE …/{account_id}`, `POST …/{account_id}/rotate` | `system#admin` |
| `GET /operators` | `system#auditor` |
| `GET /operators/roles` | `system#auditor`; for a tenant's roles, `tenant#auditor` or `system#owner` |
| `POST`, `DELETE /operators/roles` | `system#owner`; for a tenant's roles, also a `tenant#owner`, or a `tenant#admin` for roles below admin |
| `GET /audit-logs` | `system#auditor`; with `tenant_id=`, `tenant#auditor` is enough |
| `GET /cache/stats` | `system#auditor` |
| `POST /cache/invalidate` | `system#operator` |
| `GET /metrics` | `system#auditor` |

A service account also needs the matching scope
([`scopes.py`](../py_authz/control_plane/scopes.py)). Request and response
shapes are in `control-panel/openapi.json`, or on the API's own `/docs` page
if you set `CONTROL_PLANE_EXPOSE_DOCS=true` (it needs no sign-in, so keep it off
in production).

---

## 8. The Next.js frontend

`../control-panel/` is a separate Next.js app (its own `package.json`,
deployed independently of the Python backend) that calls every route
above via a BFF (Backend-for-Frontend) session — the browser holds one
httpOnly, encrypted session cookie and never a raw OIDC token; the
Next.js *server* attaches `Authorization: Bearer <token>` when it calls
this API. See [`../control-panel/README.md`](../control-panel/README.md)
for its architecture.

With the backend already running (steps 1–6 above), and Node 26 and pnpm 12
installed:

```bash
cd control-panel
pnpm install
cp .env.local.example .env.local
# Edit .env.local: CONTROL_PLANE_API_URL (this API's URL), OIDC_ISSUER/
# OIDC_CLIENT_ID (same realm/client as CONTROL_PLANE_OIDC_ISSUER/AUDIENCE
# above), OIDC_REDIRECT_URI, and a real SESSION_SECRET
# (`openssl rand -base64 32`).
pnpm dev
```

Open `http://localhost:3001`, sign in with the same Keycloak
credentials used above (`alice`/`alice` against the bundled dev realm, and the code from `make otp`);
if you skipped the `curl` calls in step 7, the break-glass bootstrap fires on
this first sign-in instead, landing you as
`system#owner`.

### Panel types come from the API's OpenAPI schema

Every route declares a pydantic response model
(`py_authz/control_plane/responses.py`). The panel's TypeScript types
are generated from them, so after changing a route's response shape run:

```bash
make openapi   # writes control-panel/openapi.json and src/lib/api-schema/
```

and commit both files. CI (`make openapi-check`, `make panel-types-check`)
fails when either is stale.

### Container images

Reference images (REL3-23), built from the repository root:

```bash
docker build -f docker/control-plane/Dockerfile -t py-authz-control-plane .
docker build -t py-authz-control-panel control-panel
```

The API image installs exactly what `uv.lock` pins, runs as uid 10001,
reports healthy only once `/readyz` passes, and drains in-flight requests
for 30 s on SIGTERM. To use your own `@ResourceModel` classes, build
`FROM` it, install your package and set `CONTROL_PLANE_MODEL_MODULE`.

To run both against the dev stack, create the RBAC store (step 3), then:

```bash
export CONTROL_PLANE_FGA_STORE_ID=... SESSION_SECRET=$(openssl rand -base64 32)
docker compose --profile app up -d --build
```

---

## 9. Tenant onboarding from a template

One YAML or JSON file can set up a whole tenant: its OpenFGA store, its
users, groups and roles in Keycloak, its relationships and policies in
OpenFGA, and its control-plane operators. Use the panel's **Onboarding**
screen, or the API:

```bash
# A starter template listing this deployment's own types and relations
# (?format=json for JSON):
curl -s -H "Authorization: Bearer $TOKEN" \
    http://localhost:8000/api/v1/onboarding/template -o tenant.yaml

# Validate it and see what would change. Writes nothing:
jq -Rs '{template: .}' tenant.yaml | curl -s -X POST \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d @- http://localhost:8000/api/v1/onboarding/preview | tee preview.json

# Apply exactly that plan. Returns a job to poll:
jq -Rs --arg hash "$(jq -r .plan_hash preview.json)" \
    '{template: ., plan_hash: $hash, reason: "New customer"}' tenant.yaml | curl -s -X POST \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d @- http://localhost:8000/api/v1/onboarding/apply
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/onboarding/jobs/<id>
```

### The template

| Section | What it creates |
| --- | --- |
| `tenant` | The OpenFGA store, running the registered model. `if_exists: merge` adds to an existing tenant; the default, `fail`, refuses. |
| `users` | Keycloak accounts, matched by username. An existing account is linked and never modified. A new one has no password and must set one at first sign-in. |
| `groups` | Keycloak groups at `/<tenant>/<name>`, with the roles they carry. |
| `roles` | Keycloak realm roles named `<tenant>:<name>`, and the OpenFGA `permissions` their holders get. |
| `relationships` | OpenFGA tuples as written, including usersets (`team:x#member`), wildcards and conditions (attribute-based policies). |
| `operators` | Control-plane roles on this tenant. |
| `checks` | Access that must be allowed or denied at the end. One that doesn't hold undoes the onboarding. |

`user:<username>` means the user declared in `users`, and is written as
that account's id, which is the token's `sub`.

A group or role may have an `openfga: {object, relation}` binding, which
also writes each holder to that object. A role's permissions then go to
the object's userset. Without a binding they are written for each holder
in the file, so **someone given the role later in Keycloak doesn't get
them** until the template is applied again as a merge. Bind roles whose
membership changes.

The authorization model isn't part of a template: it is defined in code
and rolled out by `/models/sync` and migrations.

### What makes it safe

- **Nothing changes without a preview.** `plan_hash` covers the template
  and the live state it was compared with. If either changed, apply
  answers 409.
- **It only adds.** Existing accounts, access and tuples are never changed
  or removed. The same relationship with a different condition is an
  error.
- **Failure undoes the run.** Completed steps are undone in reverse, and
  only what this run created. The job lists anything that couldn't be
  undone under `rollback_failed`. A crash of the API process itself isn't
  undone: the job is marked failed at the next start, and applying the
  template again with `if_exists: merge` completes it.
- **Groups and roles that onboarding didn't create for this tenant are
  refused**, because reusing one could hand out whatever it grants.
- **Files are untrusted input.** Repeated keys, YAML aliases, deep nesting,
  unknown fields, credentials and files over 512 KiB are rejected.

### Who may do it

| To | You need |
| --- | --- |
| Create a tenant with relationships | `system#operator` |
| Create or link Keycloak users, groups, roles | `system#admin` |
| Add to an existing tenant | also `admin` on that tenant |
| Grant `operators` | the same as `POST /operators/roles` |

A service account also needs the `tenants:write` scope, plus
`tuples:write`, `identity:write` and `operators:write` for the parts it
uses. Missing permissions are reported before anything is looked up.

### Connecting Keycloak

Without this, onboarding covers OpenFGA only, and `users` just names
subjects (give each an `id`, the token's `sub`).

Create a confidential client with only **Service accounts roles** enabled,
and give its service account the `realm-management` roles `manage-users`,
`view-users`, `query-groups` and `manage-realm` (Keycloak has no narrower
role that can create realm roles). From Keycloak 26.8.2, also add the
`kc-admin-api` client scope to the client: without it, every admin call is
refused with 401. Then set:

```bash
export CONTROL_PLANE_KEYCLOAK_CLIENT_ID=py-authz-provisioner
export CONTROL_PLANE_KEYCLOAK_CLIENT_SECRET=provisioner-dev-secret
# Only if users live in a different realm than operators:
# export CONTROL_PLANE_KEYCLOAK_ISSUER=https://idp.example.com/realms/products
# Email new users a set-password link (needs SMTP on the realm):
# export CONTROL_PLANE_KEYCLOAK_SEND_INVITES=true
```

This client can manage every user in its realm. Keep its secret in a
secret manager, and use a realm that holds only the users py-authz should
manage.

The values above are the bundled dev realm's. Keycloak imports that file
only when the realm doesn't exist, so an older dev container may lack the
client or its scope: recreate it (this discards its data)
with `docker compose up -d --force-recreate keycloak`, or add the client
by hand.

Deprovisioning a tenant also deletes the groups and roles onboarding
created for it. Accounts stay, because they may be used elsewhere, and so
does any group someone made by hand under `/<tenant>`. If Keycloak can't
be reached, the tenant is still deprovisioned and the response's
`warnings` says what to delete by hand. A service account needs
`identity:write` for this part.

### Two-factor sign-in

The dev realm asks everyone who signs in for a password and a code from
an authenticator app. Someone without one sets it up at their next
sign-in, before they get any further. Keycloak enforces this, not py-authz:
**your own realm needs the same settings**, and the API doesn't check how
someone signed in. Service accounts have no password and aren't affected.

It applies to the whole realm, including users that onboarding creates and
any other app there. Limiting it to the panel's client wouldn't be safe: a
session started in another app with only a password would also open the
panel.

A dev Keycloak from before 2.5.0 isn't updated by itself, see
[Styling the sign-in pages](#styling-the-sign-in-pages) for recreating it.
For a realm that is already in use, in Keycloak's admin console:

1. **Authentication > Flows**: duplicate `browser`. In its `forms` part,
   delete the conditional OTP sub-flow and add the step **OTP Form**, set to
   **Required**. Choose **Action > Bind flow > Browser flow**.
2. Close the other way in, the token endpoint's password grant. Turn off
   **Direct access grants** on every client that doesn't need it, or
   duplicate `direct grant`, replace its conditional OTP sub-flow with a
   required **OTP** step and bind that.
3. **Realm settings > Security defenses > Brute force detection**: turn it
   on, or codes can be guessed by someone who has the password.
4. Sessions that are already open stay open. To ask everyone now, use
   **Sessions > Sign out all active sessions**.

Until someone has set up an authenticator, whoever has their password can
set up their own. So give new accounts a temporary password, and have
administrators sign in first.

**A lost device:** an administrator checks who is asking, then deletes the
*Otp* entry under **Users > (the user) > Credentials** and signs out their
sessions. They set up a new one at their next sign-in. Keep two
administrators, or one with two devices, so that nobody is locked out for
good. Keycloak supports recovery codes from 26.3, but the dev realm doesn't
offer them.

`alice`'s authenticator in `docker/keycloak/realm.json` has a public secret
so that scripts and tests can sign in (`make otp`, `scripts/totp.py`).
Never import that file into a Keycloak others can reach.

### Styling the sign-in pages

`docker/keycloak/themes/py-authz` gives Keycloak's sign-in, password and
error pages the control panel's look, including dark mode. It holds only
styles, wording, images and a script that labels two fields: the page
templates are Keycloak's own (`keycloak.v2`), so upgrades have no templates to
merge. It is tested with Keycloak 26.8; check the pages after an upgrade.

The dev realm uses it. A dev container from before 2.4.0 has
neither the theme nor the setting. `docker compose up -d keycloak`
recreates it, which **discards its data**: the realm is imported again, and
`alice` gets a new `sub`, so update `CONTROL_PLANE_BREAK_GLASS_SUBJECT`.

For your own Keycloak, copy the folder to `/opt/keycloak/themes/py-authz`
(in a container, mount it or `COPY` it into the image) and choose
**Realm settings > Themes > Login theme**. The heading is the realm's
display name. Also turn on **Realm settings > Localization >
Internationalization**: without it the pages don't tell screen readers
their language. To rebrand it, copy the folder under another name and
change the variables at the top of `login/resources/css/py-authz.css` and
`login/resources/img/`.

---

## 10. Next steps

- **Service-account lockout.** Repeated wrong secrets lock out that account
  for that client network (/24 or /64) only, so a source guessing secrets
  locks out only itself. Each lockout logs a `service_account_lockout`
  warning to alert on. Behind a
  reverse proxy, run uvicorn with `--proxy-headers
  --forwarded-allow-ips=<proxy>` so the lockout sees the real client
  address.
- **Request limits.** Above these, the API answers 429 with a
  `Retry-After` header. 0 turns a limit off.

  | Variable | Default | Counts |
  |---|---|---|
  | `CONTROL_PLANE_REQUESTS_PER_MINUTE` | 1200 | requests per operator or service account |
  | `CONTROL_PLANE_EXPENSIVE_REQUESTS_PER_MINUTE` | 60 | the same, for onboarding, migrations, model and tenant changes, and the cache screen |
  | `CONTROL_PLANE_FAILED_SIGN_INS_PER_MINUTE` | 60 | failed sign-ins per client network |

  A network over the last limit can't try more service-account secrets.
  Operators' tokens and secrets accepted recently keep working, because
  everyone using the panel shares its address.
- **One migration per tenant at a time.** Starting another answers 409.
  If the API is killed during a migration, its next start marks the job failed and lifts the block.
- **Redis outages.** Limits and lockouts are then counted per API process
  until Redis is back; sign-in keeps working.
- **Monitoring.** `/livez` and `/readyz` are for probes.
  `CONTROL_PLANE_PROMETHEUS_METRICS=true` (needs the `prometheus` extra) serves
  `/metrics`; keep it off the public network or set
  `CONTROL_PLANE_METRICS_TOKEN`. `CONTROL_PLANE_OTEL=true` adds OpenTelemetry
  server spans. What to alert on is in
  [`architecture.md`](architecture.md#observability).
- **Production deployment.** This doc is a local dev walkthrough. For
  anything beyond that: run behind TLS termination, don't reuse the dev
  Keycloak realm/credentials, and read `ControlPlaneSettings`'s own
  docstrings for every tunable (cache size, migration concurrency, rate
  limit thresholds). The frontend's own `SESSION_SECRET` needs the same
  treatment — a real random value, not the placeholder in
  `.env.local.example`.
- **Run one API instance.** Migrations and onboarding run inside the API
  process, and an instance that starts marks every unfinished job as failed,
  including one that another instance is still running. So don't run several,
  and let the old one stop before the new one starts when you deploy. Limits,
  lockouts and provisioning locks can be shared through
  `CONTROL_PLANE_REDIS_URL`, but jobs can't yet.
