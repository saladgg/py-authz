import json
from dataclasses import dataclass, field

import anyio

from py_authz.clients.openfga import OpenFGAConnection
from py_authz.core.exceptions import ConfigurationError, TenantNotFoundError
from py_authz.core.logging import logger
from py_authz.core.model_lifecycle import ModelLifecycle
from py_authz.core.model_registry import ModelRegistry
from py_authz.core.tenant_store import TenantStore


@dataclass
class MigrationBatchResult:
    """
    Result of `MigrationManager.migrate_all()`.

    A failure on one tenant no longer aborts the whole batch (see
    ARCH2-10) — `succeeded`/`failed` report every tenant's own outcome
    instead of the caller only ever seeing the first exception.
    """

    succeeded: dict[str, str] = field(default_factory=dict)
    failed: dict[str, Exception] = field(default_factory=dict)


@dataclass
class DryRunBatchResult:
    """
    Outcome of `MigrationManager.dry_run_batch()`: which tenants' models
    would change, and which tenants couldn't be checked (REL3-9).
    """

    would_change: dict[str, bool] = field(default_factory=dict)
    failed: dict[str, Exception] = field(default_factory=dict)


class MigrationManager:
    """
    Handles tenant-wide model migrations.
    """

    def __init__(
        self,
        *,
        tenant_store: TenantStore,
        model_registry: ModelRegistry | None = None,
        api_url: str | None = None,
        connection: OpenFGAConnection | None = None,
        model_lifecycle: ModelLifecycle | None = None,
    ):
        """
        Args:
            connection / api_url: as `TenantManager`'s (ARCH3-11).
            model_lifecycle: the sync implementation (ARCH3-12). Defaults
                to `ModelLifecycle(model_registry=model_registry)`; when
                you pass one, configure its registry there.
            model_registry: where each tenant's active model id is
                recorded — what `MultiTenantAuthz(model_registry=...)`
                pins tenants to (ARCH3-13).
        """
        if connection is None and not api_url:
            raise ConfigurationError("MigrationManager needs a connection or an api_url")
        self._owns_connection = connection is None
        self.connection = connection or OpenFGAConnection(api_url)  # type: ignore[arg-type]
        self.api_url = self.connection.api_url
        self.tenant_store = tenant_store
        self.model_lifecycle = model_lifecycle or ModelLifecycle(model_registry=model_registry)
        self.model_registry = self.model_lifecycle.model_registry

    async def aclose(self) -> None:
        """Close the connection opened from `api_url`, if any."""
        if self._owns_connection:
            await self.connection.aclose()

    # -------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------

    async def migrate_all(
        self, tenant_ids: list[str], *, concurrency: int = 10
    ) -> MigrationBatchResult:
        """
        Migrate all tenants to latest model, concurrently (bounded by
        `concurrency`).

        A failure on one tenant is captured on `MigrationBatchResult.
        failed` instead of aborting the rest of the batch or discarding
        results already computed for other tenants (see ARCH2-10) —
        mirroring `AuthzEngine.bulk_enforce()`'s same fix (DX2-1).
        """
        semaphore = anyio.Semaphore(concurrency)
        result = MigrationBatchResult()

        async def worker(tenant_id: str) -> None:
            async with semaphore:
                try:
                    result.succeeded[tenant_id] = await self.migrate_tenant(tenant_id)
                except Exception as exc:
                    result.failed[tenant_id] = exc
                    logger.exception(json.dumps({"event": "migration_failed", "tenant": tenant_id}))

        async with anyio.create_task_group() as tg:
            for tenant_id in tenant_ids:
                tg.start_soon(worker, tenant_id)

        return result

    async def migrate_tenant(self, tenant_id: str) -> str:
        """
        Migrate a single tenant safely.
        """

        logger.info(json.dumps({"event": "migration_start", "tenant": tenant_id}))

        store_id = await self.tenant_store.get(tenant_id)
        if not store_id:
            # `TenantNotFoundError` (an `AuthzError`), not a bare
            # `ValueError` — a typo'd `--tenant` is an anticipated user
            # mistake, and this is the exact exception type the rest of
            # the codebase already uses for "no such tenant" (see
            # `core/tenant_resolver.py`); it's also what lets the CLI's
            # top-level handler print a friendly message and a
            # categorized exit code instead of a raw traceback (ARCH2-5).
            raise TenantNotFoundError(f"Tenant not found: {tenant_id}")

        client = self.connection.client(store_id)

        # The lifecycle diffs against OpenFGA in real time, validates, and
        # records the active model in the registry (ARCH3-12). The registry
        # is a write target only, never read back to decide whether
        # anything changed (see ARCH2-17).
        result = await self.model_lifecycle.sync(client, tenant_id=tenant_id)

        logger.info(
            json.dumps(
                {
                    "event": "migration_success" if result.changed else "migration_noop",
                    "tenant": tenant_id,
                    "model_id": result.model_id,
                }
            )
        )
        return result.model_id

    async def dry_run_tenant(self, tenant_id: str) -> bool:
        """
        Report whether `migrate_tenant(tenant_id)` would change anything,
        without uploading a new model or persisting anything (see
        REL2-10 — backs `py-authz migrate --dry-run`).

        Returns:
            bool: True if the tenant's model would change.
        """
        store_id = await self.tenant_store.get(tenant_id)
        if not store_id:
            raise TenantNotFoundError(f"Tenant not found: {tenant_id}")

        plan = await self.model_lifecycle.plan(self.connection.client(store_id))
        return plan.would_change

    async def dry_run_batch(
        self, tenant_ids: list[str], *, concurrency: int = 10
    ) -> DryRunBatchResult:
        """
        Concurrent `dry_run_tenant()` over many tenants, isolating each
        tenant's failure the same way `migrate_all()` does (ARCH2-10).
        Before REL3-9 one unreachable or stale tenant aborted the whole
        preview with a bare `ExceptionGroup` (a raw 500 from the control
        plane), discarding every other tenant's result.
        """
        semaphore = anyio.Semaphore(concurrency)
        result = DryRunBatchResult()

        async def worker(tenant_id: str) -> None:
            async with semaphore:
                try:
                    result.would_change[tenant_id] = await self.dry_run_tenant(tenant_id)
                except Exception as exc:
                    result.failed[tenant_id] = exc
                    logger.warning(
                        json.dumps({"event": "migration_dry_run_failed", "tenant": tenant_id})
                    )

        async with anyio.create_task_group() as tg:
            for tenant_id in tenant_ids:
                tg.start_soon(worker, tenant_id)

        return result

    async def dry_run_all(self, tenant_ids: list[str], *, concurrency: int = 10) -> dict[str, bool]:
        """
        Concurrent `dry_run_tenant()` over many tenants. Prefer
        `dry_run_batch()`, which reports per-tenant failures; this keeps
        its original all-or-nothing contract but raises the first
        tenant's actual error rather than a bare `ExceptionGroup`.
        """
        result = await self.dry_run_batch(tenant_ids, concurrency=concurrency)
        if result.failed:
            raise next(iter(result.failed.values()))
        return result.would_change
