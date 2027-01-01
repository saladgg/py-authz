"""Model view/sync/dry-run, version history, rollback (CP-6)."""

from typing import Any

from fastapi import APIRouter, Depends, Query

from py_authz.clients.openfga import OpenFGAConnection
from py_authz.control_plane.auth import (
    CurrentPrincipal,
    require_system_role,
    require_tenant_role,
    require_tenant_role_from_query,
)
from py_authz.control_plane.deps import (
    get_fga_connection,
    get_model_lifecycle,
    get_model_version_store,
    get_tenant_store,
)
from py_authz.control_plane.model_versions import ModelVersionStore
from py_authz.control_plane.responses import (
    ModelDryRunOut,
    ModelRollbackOut,
    ModelSyncOut,
    ModelVersionList,
)
from py_authz.control_plane.schemas import MAX_PAGE_SIZE, ModelRollbackRequest
from py_authz.control_plane.scopes import Scope
from py_authz.control_plane.throttle import expensive
from py_authz.core.exceptions import InvalidAuthzRequest, TenantNotFoundError
from py_authz.core.model_lifecycle import ModelLifecycle

router = APIRouter(tags=["models"])

_require_viewer = require_system_role("viewer", scope=Scope.MODELS_READ)
_require_sync = require_tenant_role_from_query("admin", scope=Scope.MODELS_WRITE)
_require_tenant_auditor = require_tenant_role("auditor", scope=Scope.MODELS_READ)
_require_tenant_admin = require_tenant_role("admin", scope=Scope.MODELS_WRITE)


def _version_dict(version) -> dict:
    return {
        "id": version.id,
        "tenant_id": version.tenant_id,
        "model_id": version.model_id,
        "change_summary": version.change_summary,
        "created_by": version.created_by,
        "created_at": version.created_at.isoformat(),
    }


@router.get("/models", response_model=dict[str, Any], dependencies=[Depends(_require_viewer)])
async def get_current_model(lifecycle: ModelLifecycle = Depends(get_model_lifecycle)) -> dict:
    """
    The model currently registered in this process's Python source (see
    the control-plane deployment's `CONTROL_PLANE_MODEL_MODULE` — same
    idea as the CLI's `--module` flag) — what the *next* sync of any
    tenant would upload, not what any particular tenant is running right
    now (see `GET /tenants/{id}` for that).
    """
    return lifecycle.model_factory()


@router.post("/models/sync", response_model=ModelSyncOut | ModelDryRunOut)
@expensive
async def sync_model(
    tenant_id: str,
    dry_run: bool = False,
    principal: CurrentPrincipal = Depends(_require_sync),
    tenant_store=Depends(get_tenant_store),
    lifecycle: ModelLifecycle = Depends(get_model_lifecycle),
    connection: OpenFGAConnection = Depends(get_fga_connection),
) -> dict:
    """
    Diff-and-upload the currently registered model to `tenant_id`'s
    store — or, with `dry_run=true`, only report whether it *would*
    change anything. Goes through the shared `ModelLifecycle` (ARCH3-12):
    validated, recorded in the model registry, a version recorded on an
    actual change, and the store's cached decisions purged.
    """
    store_id = await tenant_store.get(tenant_id)
    if store_id is None:
        raise TenantNotFoundError(f"Unknown tenant: {tenant_id}")

    client = connection.client(store_id)
    if dry_run:
        plan = await lifecycle.plan(client)
        return {"tenant_id": tenant_id, "dry_run": True, "would_change": plan.would_change}

    result = await lifecycle.sync(client, tenant_id=tenant_id, actor=principal.identity.id)
    return {"tenant_id": tenant_id, "model_id": result.model_id, "changed": result.changed}


@router.get(
    "/tenants/{tenant_id}/models/history",
    response_model=ModelVersionList,
    dependencies=[Depends(_require_tenant_auditor)],
)
async def model_history(
    tenant_id: str,
    limit: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    model_version_store: ModelVersionStore = Depends(get_model_version_store),
) -> dict:
    versions = await model_version_store.history(tenant_id, limit=limit, offset=offset)
    return {"items": [_version_dict(v) for v in versions]}


@router.post("/tenants/{tenant_id}/models/rollback", response_model=ModelRollbackOut)
@expensive
async def rollback_model(
    tenant_id: str,
    body: ModelRollbackRequest,
    principal: CurrentPrincipal = Depends(_require_tenant_admin),
    tenant_store=Depends(get_tenant_store),
    model_version_store: ModelVersionStore = Depends(get_model_version_store),
    lifecycle: ModelLifecycle = Depends(get_model_lifecycle),
    connection: OpenFGAConnection = Depends(get_fga_connection),
) -> dict:
    """
    Re-sync `tenant_id` to a prior `model_versions` row's schema — a
    *forward* sync to an old schema (`ModelLifecycle.sync(force=True,
    model=...)`), not a magic undo of everything
    that happened since. Recorded as its own new `model_versions` row,
    same as any other sync.
    """
    version = await model_version_store.get(body.version_id)
    if version is None or version.tenant_id != tenant_id:
        raise InvalidAuthzRequest(
            f"No model version {body.version_id} recorded for tenant {tenant_id!r}"
        )

    store_id = await tenant_store.get(tenant_id)
    if store_id is None:
        raise TenantNotFoundError(f"Unknown tenant: {tenant_id}")

    result = await lifecycle.sync(
        connection.client(store_id),
        tenant_id=tenant_id,
        force=True,
        model=version.schema_json,
        actor=principal.identity.id,
        change_note=f"rolled back to version {version.id}",
    )
    return {
        "tenant_id": tenant_id,
        "model_id": result.model_id,
        "rolled_back_to_version": version.id,
    }
