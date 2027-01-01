"""
Environment-driven configuration for the control-plane API.

Mirrors the CLI's own "env var fallback, explicit override wins"
philosophy (`cli/main.py`'s `_ENV_VARS`), but there's no CLI flag layer
here — a long-running service reads its configuration once, at process
startup, from the environment. Every field has a doc comment on the env
var it comes from so `docs/`/`.env.example` (CP-19, out of this pass's
scope) has one place to stay in sync with.
"""

import os
from dataclasses import dataclass, field

from py_authz.clients.openfga_auth import OpenFGACredentials
from py_authz.core.exceptions import ConfigurationError


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ConfigurationError(f"{name} is required to start the control-plane API")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class ControlPlaneSettings:
    """
    Args mirror the environment variables `from_env()` reads them from —
    construct directly (bypassing the environment) in tests.
    """

    # -- Product OpenFGA (the tenants MultiTenantAuthz/TenantManager/
    #    MigrationManager manage) --
    fga_api_url: str

    # -- Control-plane's own dedicated RBAC OpenFGA store (see
    #    rbac_model.py) — defaults to the same server as the product
    #    OpenFGA instance, since "no new infrastructure surface" is this
    #    backlog's own stated preference (see the architecture doc's open
    #    questions), but a distinct store on it. --
    rbac_fga_api_url: str
    rbac_fga_store_id: str
    rbac_fga_model_id: str | None = None

    # -- The adopter's own `@ResourceModel` classes must be imported into
    #    this process for `generate_model()`/`ModelSync` (GET /models,
    #    POST /models/sync — CP-6) to see anything beyond the bare `user`
    #    type — same idea as the CLI's `--module` flag
    #    (`cli/main.py`/`utils/modules.py:load_module`), just read from the
    #    environment instead of a flag since this is a long-running
    #    service, not a one-shot command. `None` (the default) means the
    #    control-plane API's own process is expected to already import
    #    the adopter's model module some other way (e.g. a shared
    #    entrypoint) before `create_app()` runs. --
    model_module: str | None = None

    # -- Postgres: tenants/tenant_models/audit_logs (existing tables) plus
    #    operators/service_accounts/model_versions/control_plane_jobs
    #    (new — see storage/schema.py's SCHEMA_FILES). One DSN, same
    #    database, per the architecture doc §2.2/§3. --
    postgres_dsn: str = ""

    # -- Redis: cache stats/invalidation (CP-9). Optional — a deployment
    #    with no Redis simply can't serve the cache screen's routes. --
    redis_url: str | None = None

    # -- Operator authentication (CP-2): any standards-compliant OIDC
    #    provider, via OIDCJWTValidator. --
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str | None = None

    # -- Break-glass bootstrap (CP-2): the *only* way the very first
    #    operator gets `system#owner` — an operator who doesn't exist yet
    #    can't be granted a role by one who does. Consumed once, only
    #    when the RBAC store has zero grants on the `system` object; see
    #    `bootstrap.py`. Empty/unset means "no break-glass" — a fresh
    #    deployment with this unset can never bootstrap its first owner
    #    and must have one seeded some other way (e.g. writing the tuple
    #    directly via the OpenFGA API once, out of band).
    break_glass_subject: str | None = None

    #: Max cached tenants held by the control-plane's `MultiTenantAuthz`
    #: (see SEC2-3/ARCH2-9) — same bound, same default, as the library's
    #: own.
    max_cached_tenants: int | None = 1000

    #: Concurrency bound for `MigrationManager.migrate_all()` jobs (CP-7).
    migration_concurrency: int = 10

    # -- Rate limiting on the service-account secret-verification path
    #    (CP-16) — see `rate_limit.RateLimitPolicy`. --
    service_account_rate_limit_max_attempts: int = 5
    service_account_rate_limit_lockout_seconds: int = 300

    #: Requests a minute before a 429 (see `throttle.py`); 0 turns one off.
    #: Failed sign-ins are counted per client network, the others per
    #: operator or service account. "Expensive" routes start heavy work:
    #: onboarding, migrations, model and tenant changes, cache clearing.
    failed_sign_ins_per_minute: int = 60
    requests_per_minute: int = 1200
    expensive_requests_per_minute: int = 60

    # -- Postgres pool (REL3-14). One pool per replica, shared by every
    #    control-plane store and the audit writer. Each store used to open
    #    its own fixed-size pool, ~60 connections per replica at boot,
    #    enough for two replicas to exhaust Postgres's default
    #    `max_connections=100`. The pool starts at `min` and grows on
    #    demand up to `max`. --
    postgres_pool_min_size: int = 1
    postgres_pool_max_size: int = 10

    #: Run the bundled DDL (`apply_schema()`) at startup (REL3-10 part).
    #: Set false in production and apply schema out of band, so replicas
    #: don't race DDL on every boot.
    apply_schema_on_startup: bool = True

    #: Operator-token hardening (SEC3-8) — see `OIDCJWTValidator`'s
    #: `expected_typ`/`allowed_azp`. For Keycloak, set `oidc_expected_typ`
    #: to "Bearer" (rejects ID tokens) and `oidc_allowed_azp` to the
    #: control panel's own client id.
    oidc_expected_typ: str | None = None
    oidc_allowed_azp: tuple[str, ...] | None = None

    #: Serve `/docs`, `/redoc` and `/openapi.json` (SEC3-11). Off by
    #: default: they publish the full admin API surface without
    #: authentication.
    expose_docs: bool = False

    #: Seconds the RBAC engine caches a role decision (REL3-19); 0 turns
    #: the cache off. A grant or revoke made through this replica drops
    #: that principal's cached decisions at once; other replicas see the
    #: change within this many seconds.
    rbac_cache_ttl: int = 5

    #: How often (seconds) `GET /auth/me` re-records an operator's login
    #: (REL3-19). The panel calls it on every page load.
    operator_login_interval: int = 300

    #: Serve Prometheus text-format metrics at `/metrics` (REL3-24; needs
    #: the `prometheus` extra). Unversioned and outside `/api/v1`, for a
    #: scraper. Restrict it at the network level, and/or set
    #: `metrics_token` to require `Authorization: Bearer <token>`.
    prometheus_metrics: bool = False
    metrics_token: str | None = None

    #: Largest request body accepted, in bytes; anything bigger gets a 413
    #: before it is parsed or authenticated. The default leaves room for
    #: the largest onboarding template (512 Ki characters, more in bytes).
    max_body_bytes: int = 2 * 1024 * 1024

    #: Instrument the API with OpenTelemetry server spans (DX3-20). Needs
    #: `opentelemetry-instrumentation-fastapi` installed next to your
    #: OTel SDK; py-authz's own spans (decisions, OpenFGA calls) need only
    #: the `otel` extra and are emitted whenever an SDK is configured.
    otel_instrument: bool = False

    #: Credentials for the product OpenFGA (SEC3-5): `FGA_API_TOKEN` (a
    #: preshared key), or `FGA_CLIENT_ID`/`FGA_CLIENT_SECRET`/
    #: `FGA_TOKEN_URL` (+ `FGA_API_AUDIENCE`, `FGA_API_SCOPES`) for OIDC.
    fga_credentials: OpenFGACredentials = field(default_factory=OpenFGACredentials)

    #: Credentials for the RBAC OpenFGA: the same variables prefixed
    #: `CONTROL_PLANE_FGA_`. `None` (none of them set) reuses
    #: `fga_credentials` when the RBAC store is on the product server.
    rbac_fga_credentials: OpenFGACredentials | None = None

    #: Silence the startup warning about the RBAC store sharing an
    #: unauthenticated OpenFGA with the product (SEC3-5). Only for local
    #: development.
    allow_shared_unauthenticated_fga: bool = False

    #: Keycloak provisioning for tenant onboarding (CP-20): a confidential
    #: client whose service account holds `realm-management` roles. Without
    #: it, onboarding covers OpenFGA only. The realm defaults to the one
    #: operators sign in to.
    keycloak_client_id: str | None = None
    keycloak_client_secret: str | None = None
    keycloak_issuer: str | None = None
    #: Email new users a set-password link. Needs SMTP on the realm.
    keycloak_send_invites: bool = False

    extra: dict = field(default_factory=dict)

    @property
    def effective_keycloak_issuer(self) -> str:
        return self.keycloak_issuer or self.oidc_issuer

    @property
    def rbac_shares_product_fga(self) -> bool:
        """Whether the RBAC store lives on the product OpenFGA server."""
        return self.rbac_fga_api_url.rstrip("/") == self.fga_api_url.rstrip("/")

    def effective_rbac_fga_credentials(self) -> OpenFGACredentials:
        """`rbac_fga_credentials`, falling back to the product's when the
        RBAC store shares the product server."""
        if self.rbac_fga_credentials is not None:
            return self.rbac_fga_credentials
        if self.rbac_shares_product_fga:
            return self.fga_credentials
        return OpenFGACredentials()

    @classmethod
    def from_env(cls) -> "ControlPlaneSettings":
        fga_api_url = _required("FGA_API_URL")
        rbac_credentials = OpenFGACredentials.from_env("CONTROL_PLANE_FGA_")
        return cls(
            fga_credentials=OpenFGACredentials.from_env("FGA_"),
            rbac_fga_credentials=rbac_credentials if rbac_credentials.configured else None,
            allow_shared_unauthenticated_fga=_env_bool(
                "CONTROL_PLANE_ALLOW_SHARED_UNAUTHENTICATED_FGA", False
            ),
            fga_api_url=fga_api_url,
            rbac_fga_api_url=os.environ.get("CONTROL_PLANE_FGA_API_URL", fga_api_url),
            rbac_fga_store_id=_required("CONTROL_PLANE_FGA_STORE_ID"),
            rbac_fga_model_id=os.environ.get("CONTROL_PLANE_FGA_MODEL_ID"),
            model_module=os.environ.get("CONTROL_PLANE_MODEL_MODULE"),
            postgres_dsn=_required("CONTROL_PLANE_POSTGRES_DSN"),
            redis_url=os.environ.get("CONTROL_PLANE_REDIS_URL"),
            oidc_issuer=_required("CONTROL_PLANE_OIDC_ISSUER"),
            oidc_audience=_required("CONTROL_PLANE_OIDC_AUDIENCE"),
            oidc_jwks_url=os.environ.get("CONTROL_PLANE_OIDC_JWKS_URL"),
            break_glass_subject=os.environ.get("CONTROL_PLANE_BREAK_GLASS_SUBJECT"),
            max_cached_tenants=int(os.environ["CONTROL_PLANE_MAX_CACHED_TENANTS"])
            if os.environ.get("CONTROL_PLANE_MAX_CACHED_TENANTS")
            else 1000,
            migration_concurrency=int(os.environ.get("CONTROL_PLANE_MIGRATION_CONCURRENCY", "10")),
            service_account_rate_limit_max_attempts=int(
                os.environ.get("CONTROL_PLANE_SA_RATE_LIMIT_MAX_ATTEMPTS", "5")
            ),
            service_account_rate_limit_lockout_seconds=int(
                os.environ.get("CONTROL_PLANE_SA_RATE_LIMIT_LOCKOUT_SECONDS", "300")
            ),
            failed_sign_ins_per_minute=int(
                os.environ.get("CONTROL_PLANE_FAILED_SIGN_INS_PER_MINUTE", "60")
            ),
            requests_per_minute=int(os.environ.get("CONTROL_PLANE_REQUESTS_PER_MINUTE", "1200")),
            expensive_requests_per_minute=int(
                os.environ.get("CONTROL_PLANE_EXPENSIVE_REQUESTS_PER_MINUTE", "60")
            ),
            postgres_pool_min_size=int(os.environ.get("CONTROL_PLANE_PG_POOL_MIN_SIZE", "1")),
            postgres_pool_max_size=int(os.environ.get("CONTROL_PLANE_PG_POOL_MAX_SIZE", "10")),
            apply_schema_on_startup=_env_bool("CONTROL_PLANE_APPLY_SCHEMA", True),
            expose_docs=_env_bool("CONTROL_PLANE_EXPOSE_DOCS", False),
            prometheus_metrics=_env_bool("CONTROL_PLANE_PROMETHEUS_METRICS", False),
            metrics_token=os.environ.get("CONTROL_PLANE_METRICS_TOKEN") or None,
            max_body_bytes=int(os.environ.get("CONTROL_PLANE_MAX_BODY_BYTES") or 2 * 1024 * 1024),
            otel_instrument=_env_bool("CONTROL_PLANE_OTEL", False),
            rbac_cache_ttl=int(os.environ.get("CONTROL_PLANE_RBAC_CACHE_TTL", "5")),
            operator_login_interval=int(
                os.environ.get("CONTROL_PLANE_OPERATOR_LOGIN_INTERVAL", "300")
            ),
            oidc_expected_typ=os.environ.get("CONTROL_PLANE_OIDC_EXPECTED_TYP") or None,
            oidc_allowed_azp=tuple(
                a.strip()
                for a in os.environ.get("CONTROL_PLANE_OIDC_ALLOWED_AZP", "").split(",")
                if a.strip()
            )
            or None,
            keycloak_client_id=os.environ.get("CONTROL_PLANE_KEYCLOAK_CLIENT_ID") or None,
            keycloak_client_secret=os.environ.get("CONTROL_PLANE_KEYCLOAK_CLIENT_SECRET") or None,
            keycloak_issuer=os.environ.get("CONTROL_PLANE_KEYCLOAK_ISSUER") or None,
            keycloak_send_invites=_env_bool("CONTROL_PLANE_KEYCLOAK_SEND_INVITES", False),
        )
