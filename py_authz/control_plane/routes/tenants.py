"""
Tenant CRUD (CP-4). Creating/listing tenants is a system-wide action
(`system#operator`+), and whoever creates one becomes its admin; viewing
one tenant is that tenant's own `tenant#auditor`+; deprovisioning accepts
either that tenant's `tenant#admin` or `system#owner` (see
`auth.require_tenant_admin_or_system_owner`'s docstring).
"""

import json
import logging

from fastapi import APIRouter, Depends, Query

from py_authz.cache.retry import invalidate_or_retry
from py_authz.control_plane.auth import (
    CurrentPrincipal,
    require_system_role,
    require_tenant_admin_or_system_owner,
    require_tenant_role,
)
from py_authz.control_plane.deps import (
    get_keycloak,
    get_model_registry,
    get_multi_tenant_authz,
    get_rbac_authz,
    get_redis_cache,
    get_tenant_manager,
    get_tenant_store,
)
from py_authz.control_plane.rbac_model import Tenant
from py_authz.control_plane.responses import TenantDeprovisionOut, TenantList, TenantOut
from py_authz.control_plane.role_grants import delete_object_role_grants
from py_authz.control_plane.schemas import MAX_PAGE_SIZE, TenantCreateRequest
from py_authz.control_plane.scopes import Scope
from py_authz.control_plane.throttle import expensive
from py_authz.core.exceptions import AuthzError, TenantNotFoundError
from py_authz.core.types import Resource

logger = logging.getLogger("py_authz.control_plane.tenants")

router = APIRouter(prefix="/tenants", tags=["tenants"])

_require_operator = require_system_role("operator", scope=Scope.TENANTS_WRITE)
_require_auditor_system = require_system_role("auditor", scope=Scope.TENANTS_READ)
_require_tenant_auditor = require_tenant_role("auditor", scope=Scope.TENANTS_READ)
_require_tenant_admin = require_tenant_role("admin", scope=Scope.TENANTS_WRITE)
_require_deprovision = require_tenant_admin_or_system_owner(scope=Scope.TENANTS_WRITE)


@router.post("", response_model=TenantOut)
@expensive
async def create_tenant(
    body: TenantCreateRequest,
    principal: CurrentPrincipal = Depends(_require_operator),
    tenant_manager=Depends(get_tenant_manager),
    multi_tenant_authz=Depends(get_multi_tenant_authz),
    rbac_authz=Depends(get_rbac_authz),
) -> dict:
    """Provisions immediately (creates the real OpenFGA store + syncs
    the current model) rather than deferring to the async job system
    (CP-7) — provisioning a single tenant is fast (one store creation,
    one model sync), unlike an all-tenants migration.

    The caller becomes `tenant#admin` of a tenant this call creates:
    system roles don't reach into tenants, so otherwise nobody could open
    it. For a tenant that already exists nothing is granted, or any
    operator could make themselves its admin."""
    result = await tenant_manager.ensure(body.tenant_id)
    # Drop any instance cached against a previous store for this id
    # (REL3-4) — e.g. a tenant deprovisioned and recreated.
    await multi_tenant_authz.evict(body.tenant_id)
    if result.created:
        try:
            await rbac_authz.grant(
                principal.identity,
                "admin",
                Resource(type=Tenant.type, id=body.tenant_id),
                reason=f"created tenant {body.tenant_id}",
                actor=principal.identity,
            )
        except Exception:
            # A retry would find the tenant existing and grant nothing.
            await tenant_manager.deprovision(body.tenant_id)
            raise
    return {"tenant_id": body.tenant_id, "store_id": result.store_id}


@router.get("", response_model=TenantList, dependencies=[Depends(_require_auditor_system)])
async def list_tenants(
    limit: int = Query(100, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    tenant_store=Depends(get_tenant_store),
) -> dict:
    ids = await tenant_store.list_tenant_ids(limit=limit, offset=offset)
    # DX3-14: the panel capped its tenant count at its page size. A store
    # without `count_tenants()` (a custom one) reports no total.
    count = getattr(tenant_store, "count_tenants", None)
    return {"items": ids, "total": await count() if count is not None else None}


@router.get(
    "/{tenant_id}", response_model=TenantOut, dependencies=[Depends(_require_tenant_auditor)]
)
async def get_tenant(tenant_id: str, tenant_store=Depends(get_tenant_store)) -> dict:
    store_id = await tenant_store.get(tenant_id)
    if store_id is None:
        raise TenantNotFoundError(f"Unknown tenant: {tenant_id}")
    return {"tenant_id": tenant_id, "store_id": store_id}


@router.post(
    "/{tenant_id}/provision",
    response_model=TenantOut,
    dependencies=[Depends(_require_tenant_admin)],
)
@expensive
async def provision_tenant(
    tenant_id: str,
    tenant_manager=Depends(get_tenant_manager),
    multi_tenant_authz=Depends(get_multi_tenant_authz),
) -> dict:
    """Idempotent — re-provisioning an already-provisioned tenant just
    returns its existing `store_id` (see `TenantManager.provision()`)."""
    store_id = await tenant_manager.provision(tenant_id)
    await multi_tenant_authz.evict(tenant_id)  # REL3-4
    return {"tenant_id": tenant_id, "store_id": store_id}


@router.delete("/{tenant_id}", response_model=TenantDeprovisionOut)
@expensive
async def deprovision_tenant(
    tenant_id: str,
    principal: CurrentPrincipal = Depends(_require_deprovision),
    tenant_manager=Depends(get_tenant_manager),
    model_registry=Depends(get_model_registry),
    tenant_store=Depends(get_tenant_store),
    multi_tenant_authz=Depends(get_multi_tenant_authz),
    rbac_authz=Depends(get_rbac_authz),
    redis_cache=Depends(get_redis_cache),
    keycloak=Depends(get_keycloak),
) -> dict:
    """Deletes the real OpenFGA store and this tenant's `tenants`/
    `tenant_models` rows (see `TenantManager.deprovision()`, CP-4).
    Idempotent — deprovisioning an already-gone tenant is a no-op, not
    a 404, matching `TenantStore.delete()`'s contract.

    Then removes everything else tied to the tenant id, which used to
    outlive it:

    - every role grant on `tenant:<id>` in the RBAC store (SEC3-7) —
      tenant ids are human-chosen and get reused, and a new tenant under
      the same id used to inherit the old tenant's admins;
    - this process's cached `Authz` for it (REL3-4), bound to the store
      that was just deleted;
    - its cached decisions (namespaced by the old store id);
    - the Keycloak groups and roles onboarding created for it (CP-20).
      Accounts stay: they may be used elsewhere.
    """
    store_id = await tenant_store.get(tenant_id)
    await tenant_manager.deprovision(tenant_id, model_registry=model_registry)

    roles_removed = await delete_object_role_grants(
        rbac_authz,
        Resource(type=Tenant.type, id=tenant_id),
        reason=f"tenant {tenant_id} deprovisioned",
        actor=principal.identity,
    )
    await multi_tenant_authz.evict(tenant_id)
    cache_deleted = 0

    async def purge() -> None:
        nonlocal cache_deleted
        cache_deleted = await redis_cache.delete_by_prefix(f"{store_id}:")

    purged = not store_id or redis_cache is None or await invalidate_or_retry(purge)

    removed, warnings = await _clean_up_keycloak(keycloak, tenant_id, principal)
    if not purged:
        warnings.append(
            "This tenant's cached decisions couldn't be cleared. That's being retried; "
            "if it keeps failing, they expire on their own."
        )
    return {
        "status": "deprovisioned",
        "tenant_id": tenant_id,
        "roles_removed": roles_removed,
        "cache_entries_deleted": cache_deleted,
        "keycloak_removed": removed,
        "warnings": warnings,
    }


async def _clean_up_keycloak(
    keycloak, tenant_id: str, principal: CurrentPrincipal
) -> tuple[list[str], list[str]]:
    """The tenant is already gone, so a problem here is a warning."""
    if keycloak is None:
        return [], []
    if principal.kind == "service_account" and Scope.IDENTITY_WRITE not in principal.scopes:
        return [], [f"Keycloak groups and roles were kept: that needs {Scope.IDENTITY_WRITE}"]
    try:
        removed, kept = await keycloak.delete_tenant(tenant_id)
    except AuthzError:
        logger.exception(json.dumps({"event": "keycloak_cleanup_failed", "tenant": tenant_id}))
        return [], ["Keycloak clean-up failed. Remove the tenant's groups and roles there by hand"]
    logger.info(json.dumps({"event": "keycloak_cleanup", "tenant": tenant_id, "removed": removed}))
    return removed, [f"Keycloak group {path} was kept: it isn't only onboarding's" for path in kept]
