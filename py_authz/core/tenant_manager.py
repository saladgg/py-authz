import json
import re
from contextlib import asynccontextmanager
from dataclasses import dataclass

from py_authz.clients.openfga import OpenFGAConnection
from py_authz.core.exceptions import ConfigurationError, InvalidAuthzRequest
from py_authz.core.logging import logger
from py_authz.core.model_lifecycle import ModelLifecycle
from py_authz.core.tenant_store import TenantStore

#: Conservative default allowlist for a `tenant_id` reaching `provision()`
#: — 1-128 chars, alphanumeric plus `_.-`, not starting/ending on a
#: separator. `tenant_id` can originate from request-derived input (e.g.
#: an `X-Tenant-ID` header via `MultiTenantAuthz`), so it's validated
#: before being used to name a real OpenFGA store or logged (see SEC2-3).
#: Override via `TenantManager(tenant_id_pattern=...)` if your tenant IDs
#: need a different shape (e.g. UUIDs, or a `:`-bearing convention).
DEFAULT_TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9])?$")


@dataclass(frozen=True)
class ProvisionResult:
    """Outcome of `TenantManager.ensure()`."""

    store_id: str
    #: Whether this call created the tenant (`False`: it already existed).
    created: bool


class TenantManager:
    """
    Handles tenant provisioning lifecycle.

    Responsibilities:
        - create store
        - sync model (through `ModelLifecycle`, which also records the
          tenant's model in the registry, when one is configured)
        - persist mapping
    """

    def __init__(
        self,
        *,
        tenant_store: TenantStore,
        api_url: str | None = None,
        connection: OpenFGAConnection | None = None,
        lock_manager=None,
        tenant_id_pattern: "re.Pattern[str] | str | None" = None,
        model_lifecycle: ModelLifecycle | None = None,
    ):
        """
        Args:
            connection: the shared `OpenFGAConnection` (ARCH3-11) — carries
                credentials, timeouts and retries. Alternatively pass
                `api_url` and the manager opens (and `aclose()` closes) its
                own unauthenticated connection.
            model_lifecycle: how a new store's model is synced (ARCH3-12):
                model factory, validator, registry and version store.
                Defaults to `ModelLifecycle()` (global registry, validator
                on).
            tenant_id_pattern: overrides `DEFAULT_TENANT_ID_PATTERN` — a
                compiled `re.Pattern` or a pattern string, matched with
                `fullmatch()` against every `tenant_id` passed to
                `provision()`. See SEC2-3: without this, an
                attacker-controlled `tenant_id` (e.g. reaching
                `MultiTenantAuthz` via an unauthenticated header) could
                force unbounded, arbitrarily-named OpenFGA store creation.
        """
        if connection is None and not api_url:
            raise ConfigurationError("TenantManager needs a connection or an api_url")
        self._owns_connection = connection is None
        self.connection = connection or OpenFGAConnection(api_url)  # type: ignore[arg-type]
        self.api_url = self.connection.api_url
        self.model_lifecycle = model_lifecycle or ModelLifecycle()
        self.tenant_store = tenant_store
        self.lock_manager = lock_manager
        self._tenant_id_pattern = (
            re.compile(tenant_id_pattern)
            if isinstance(tenant_id_pattern, str)
            else (tenant_id_pattern or DEFAULT_TENANT_ID_PATTERN)
        )

    # -------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------

    def validate_tenant_id(self, tenant_id: str) -> None:
        """Raise `InvalidAuthzRequest` if `tenant_id` doesn't match this
        manager's `tenant_id_pattern`."""
        if not self._tenant_id_pattern.fullmatch(tenant_id):
            raise InvalidAuthzRequest(
                f"Invalid tenant_id {tenant_id!r}: must match {self._tenant_id_pattern.pattern!r}"
            )

    async def provision(self, tenant_id: str) -> str:
        """
        Provision a tenant.

        Returns:
            str: store_id

        Raises:
            InvalidAuthzRequest: if `tenant_id` doesn't match
                `tenant_id_pattern` — rejected before any lookup, lock
                acquisition, or store creation is attempted.
        """
        return (await self.ensure(tenant_id)).store_id

    async def ensure(self, tenant_id: str) -> ProvisionResult:
        """`provision()`, also reporting whether *this* call created the
        tenant, so a caller that rolls back on failure (CP-20) never
        deletes a tenant someone else provisioned."""
        self.validate_tenant_id(tenant_id)

        logger.info(json.dumps({"event": "provision_start", "tenant": tenant_id}))
        existing = await self.tenant_store.get(tenant_id)
        if existing:
            return ProvisionResult(existing, created=False)

        async with self._provision_lock(tenant_id):
            # Re-check under lock: another caller may have provisioned
            # between our initial get() and lock acquisition.
            existing = await self.tenant_store.get(tenant_id)
            if existing:
                return ProvisionResult(existing, created=False)

            client = self.connection.client()
            # Assigned only once `create_store()` succeeds. Referencing an
            # unassigned `store_id` in the log line below used to raise
            # `UnboundLocalError` when `create_store()` itself failed,
            # masking the real (and far more actionable) exception.
            store_id: str | None = None
            try:
                store_id = await client.create_store(name=tenant_id)
                client = self.connection.client(store_id)

                await self.model_lifecycle.sync(client, tenant_id=tenant_id, force=True)

                await self.tenant_store.set(tenant_id, store_id)

                logger.info(
                    json.dumps(
                        {
                            "event": "provision_success",
                            "tenant": tenant_id,
                            "store_id": store_id,
                        }
                    )
                )
                return ProvisionResult(store_id, created=True)
            except Exception:
                logger.exception(
                    json.dumps(
                        {
                            "event": "provision_failed",
                            "tenant": tenant_id,
                            "store_id": store_id,
                        }
                    )
                )
                if store_id is not None:
                    # `create_store()` succeeded but a later step (model
                    # sync, persisting the mapping) failed — clean up the
                    # orphaned store instead of leaving it behind forever
                    # (see ARCH2-8). Best-effort: a failure here must not
                    # mask the original exception.
                    try:
                        await client.delete_store(store_id)
                    except Exception:
                        logger.exception(
                            json.dumps(
                                {
                                    "event": "provision_cleanup_failed",
                                    "tenant": tenant_id,
                                    "store_id": store_id,
                                }
                            )
                        )
                raise

    async def aclose(self) -> None:
        """Close the connection this manager opened from `api_url` (a
        `connection` passed in is left to its owner)."""
        if self._owns_connection:
            await self.connection.aclose()

    async def deprovision(self, tenant_id: str, *, model_registry=None) -> None:
        """
        Deprovision a tenant: delete its real OpenFGA store, then remove
        its `tenant_store` mapping (and, if `model_registry` is given,
        its `tenant_models`-shaped row too).

        Symmetric with `provision()`'s safety posture: `tenant_id` is
        validated against the same pattern first (rejected before any
        lookup or deletion is attempted), and start/success/failure are
        logged the same way. Deprovisioning a `tenant_id` with no known
        mapping is a no-op, not an error — matches `TenantStore.delete()`'s
        idempotent contract.

        The OpenFGA store is deleted *before* the tenant_store mapping is
        removed: if store deletion fails, the tenant is left exactly as
        provisioned (still resolvable, safe to retry) rather than in a
        state where the mapping is gone but the real store — and
        everything a caller might still expect to reach through it — is
        not. This is not locked the way `provision()` is (no concurrent
        "first deprovisioner wins" race to protect against beyond
        `delete_store()`/`delete()`'s own idempotency): deprovisioning is
        an explicit, operator-driven action, not something two concurrent
        first-callers might both trigger for the same tenant the way
        auto-provisioning can.

        Args:
            tenant_id: The tenant to deprovision.
            model_registry: Optional `ModelRegistry`-shaped object (see
                `core/model_registry.py`) whose row for `tenant_id`
                should also be removed. Defaults to the model lifecycle's
                registry, if it has one.

        Raises:
            InvalidAuthzRequest: if `tenant_id` doesn't match
                `tenant_id_pattern`.
        """
        self.validate_tenant_id(tenant_id)

        logger.info(json.dumps({"event": "deprovision_start", "tenant": tenant_id}))

        store_id = await self.tenant_store.get(tenant_id)
        if not store_id:
            logger.info(
                json.dumps(
                    {"event": "deprovision_noop", "tenant": tenant_id, "reason": "not_provisioned"}
                )
            )
            return

        client = self.connection.client(store_id)
        try:
            await client.delete_store(store_id)
        except Exception:
            logger.exception(
                json.dumps(
                    {"event": "deprovision_failed", "tenant": tenant_id, "store_id": store_id}
                )
            )
            raise

        await self.tenant_store.delete(tenant_id)
        registry = model_registry or self.model_lifecycle.model_registry
        if registry is not None:
            await registry.delete(tenant_id)

        logger.info(
            json.dumps({"event": "deprovision_success", "tenant": tenant_id, "store_id": store_id})
        )

    @asynccontextmanager
    async def _provision_lock(self, tenant_id: str):
        if self.lock_manager is None:
            yield
            return

        async with self.lock_manager.lock(f"py_authz:provision:{tenant_id}"):
            yield
