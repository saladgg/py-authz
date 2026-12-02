import json
import sys

from py_authz.cli.config import get_env
from py_authz.clients.openfga import OpenFGAConnection
from py_authz.clients.openfga_auth import OpenFGACredentials
from py_authz.core.exceptions import ConfigurationError, ExternalServiceError
from py_authz.core.migrations_manager import MigrationManager
from py_authz.core.model_registry import InMemoryModelRegistry, ModelRegistry
from py_authz.core.tenant_store import InMemoryTenantStore, TenantStore


async def _build_backends(backend: str, conn: str | None) -> tuple[TenantStore, ModelRegistry]:
    """
    Construct the tenant store + model registry pair for `--backend`.

    `postgres` and `redis` share one connection string across both the
    tenant store and model registry — in practice they live in the same
    database/Redis instance. `memory` is for exercising this command
    without real infrastructure: a fresh in-memory store starts empty on
    every run, so it can never actually have tenants to find — it is not
    a usable production backend.
    """
    if backend == "memory":
        return InMemoryTenantStore(), InMemoryModelRegistry()

    if backend == "postgres":
        from py_authz.storage.postgres import PostgresModelRegistry, PostgresTenantStore

        dsn = conn or get_env("TENANT_STORE_CONN", required=True)
        tenant_store = PostgresTenantStore(dsn=dsn)
        model_registry = PostgresModelRegistry(dsn=dsn)
        await tenant_store.connect()
        try:
            await model_registry.connect()
        except BaseException:
            # Don't leak the tenant store's pool if the second connect fails.
            await tenant_store.close()
            raise
        return tenant_store, model_registry

    if backend == "redis":
        from py_authz.storage.redis import RedisModelRegistry, RedisTenantStore

        url = conn or get_env("TENANT_STORE_CONN", required=True)
        return RedisTenantStore(url), RedisModelRegistry(url)

    raise ValueError(f"Unknown --backend: {backend!r} (expected memory, postgres, or redis)")


async def _close_backends(tenant_store: TenantStore, model_registry: ModelRegistry) -> None:
    """
    Release `tenant_store`/`model_registry`'s connections, if they have
    any to release.

    `_build_backends()` returns concrete classes with wildly different
    lifecycles (`InMemoryTenantStore` owns nothing; `PostgresTenantStore`/
    `RedisTenantStore` own a connection pool) — duck-typed via
    `hasattr(..., "close")` rather than importing every possible concrete
    type here. Previously nothing called this at all, leaking a Postgres
    pool (or, before REL2-8, being unable to close a Redis client even if
    it wanted to — `RedisTenantStore`/`RedisModelRegistry` had no
    `close()`) on every `--backend postgres`/`--backend redis` invocation.
    """
    for backend in (tenant_store, model_registry):
        close = getattr(backend, "close", None)
        if close is not None:
            await close()


async def migrate_command(
    *,
    api_url: str | None = None,
    backend: str = "memory",
    conn: str | None = None,
    tenant_ids: list[str] | None = None,
    dry_run: bool = False,
    yes: bool = False,
    json_output: bool = False,
    allow_empty: bool = False,
) -> None:
    """
    Roll the current model out across tenants via `MigrationManager`.

    Args:
        api_url: OpenFGA API URL (falls back to `FGA_API_URL`).
        backend: where tenant→store mappings and model versions live —
            `memory` (testing only), `postgres`, or `redis`.
        conn: connection string for `backend` (Postgres DSN or Redis URL;
            falls back to `TENANT_STORE_CONN`).
        tenant_ids: migrate exactly these tenants; omit to migrate every
            tenant the backend's `list_tenant_ids()` reports (i.e.
            `--all-tenants`).
        dry_run: report which tenants would change without uploading or
            persisting anything (see REL2-10).
        yes: skip the confirmation prompt for `--all-tenants`. Required
            in a non-interactive context (no TTY) — see below.
        json_output: print one machine-readable JSON summary to stdout
            instead of the free-text, per-tenant lines below (see
            DX2-15) — meant for CI pipelines that want structured
            per-tenant results without line-parsing free text.
    """
    api_url = api_url or get_env("FGA_API_URL", required=True)

    tenant_store, model_registry = await _build_backends(backend, conn)

    try:
        all_tenants_mode = not tenant_ids
        ids = tenant_ids if tenant_ids else await tenant_store.list_tenant_ids()

        if not ids:
            _report_no_tenants(backend=backend, json_output=json_output, allow_empty=allow_empty)
            return

        needs_confirmation = not dry_run and all_tenants_mode and not yes
        if needs_confirmation and not _confirm_all_tenants(len(ids), json_output=json_output):
            return

        # FGA_API_TOKEN / FGA_CLIENT_* authenticate to OpenFGA (SEC3-5).
        async with OpenFGAConnection(
            api_url, auth=OpenFGACredentials.from_env("FGA_").build_auth()
        ) as connection:
            manager = MigrationManager(
                connection=connection,
                tenant_store=tenant_store,
                model_registry=model_registry,
            )
            if dry_run:
                await _run_dry_run(manager, ids, json_output=json_output)
            else:
                await _run_migration(manager, ids, json_output=json_output)
    finally:
        await _close_backends(tenant_store, model_registry)


# ARCH3-17: `migrate_command` was one function with cyclomatic complexity
# 20; each step below is one decision it used to make inline.


def _report_no_tenants(*, backend: str, json_output: bool, allow_empty: bool) -> None:
    if json_output:
        print(json.dumps({"tenants_found": 0, "succeeded": {}, "failed": {}}))
    else:
        print("No tenants found — nothing to migrate.")
    if backend == "memory":
        print(
            "warning: --backend memory starts empty; did you mean postgres or redis?",
            file=sys.stderr,
        )
    # DX3-8: a CI job pointing at the wrong (or an empty) backend used to
    # exit 0 here having migrated nothing.
    if not allow_empty:
        raise ConfigurationError(
            "--all-tenants found no tenants in the configured backend; "
            "pass --allow-empty if that's expected"
        )


def _confirm_all_tenants(count: int, *, json_output: bool) -> bool:
    """
    `--all-tenants` rolls a model change out to every tenant this backend
    knows about — a destructive, hard-to-undo operation (REL2-10). Refuse
    to guess in a non-interactive context (no TTY, e.g. CI) instead of
    blocking forever on `input()`: an automated caller must pass `--yes`.
    Runs before the `MigrationManager` is built, so a decline leaves no
    side effects. Returns whether to continue.
    """
    if not sys.stdin.isatty():
        raise ConfigurationError(
            "Refusing to migrate all tenants non-interactively without "
            "--yes. Pass --dry-run first to preview, or --yes to confirm."
        )
    confirmation = input(
        f"About to migrate {count} tenant(s) to the current model. Continue? [y/N] "
    )
    if confirmation.strip().lower() in ("y", "yes"):
        return True
    if json_output:
        print(json.dumps({"aborted": True}))
    else:
        print("Aborted.")
    return False


async def _run_dry_run(manager: MigrationManager, ids: list[str], *, json_output: bool) -> None:
    preview = await manager.dry_run_batch(ids)
    if json_output:
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "changes": preview.would_change,
                    "failed": {tid: str(err) for tid, err in preview.failed.items()},
                }
            )
        )
    else:
        for tenant_id, would_change in preview.would_change.items():
            print(f"{tenant_id}: {'would migrate' if would_change else 'no change'}")
        for tenant_id, error in preview.failed.items():
            print(f"{tenant_id}: could not check ({error})")
    if preview.failed:
        raise ExternalServiceError(
            f"{len(preview.failed)} of {len(ids)} tenant(s) could not be checked"
        )


async def _run_migration(manager: MigrationManager, ids: list[str], *, json_output: bool) -> None:
    result = await manager.migrate_all(ids)
    if json_output:
        print(
            json.dumps(
                {
                    "succeeded": result.succeeded,
                    "failed": {tenant_id: str(error) for tenant_id, error in result.failed.items()},
                }
            )
        )
    else:
        for tenant_id, model_id in result.succeeded.items():
            print(f"{tenant_id}: {model_id}")
        for tenant_id, error in result.failed.items():
            print(f"{tenant_id}: FAILED - {error}", file=sys.stderr)
    if result.failed:
        raise ExternalServiceError(
            f"{len(result.failed)} of {len(ids)} tenant(s) failed to migrate"
        )
