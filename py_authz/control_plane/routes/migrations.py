"""
Async migrations (CP-7): a request that would otherwise block for the
duration of a same-shape `py-authz migrate` CLI invocation instead
returns a job immediately; the actual work runs via `JobRunner` (CP-7)
using the existing `MigrationManager` unchanged.
"""

from fastapi import APIRouter, Depends, HTTPException, Query

from py_authz.control_plane.auth import CurrentPrincipal, require_system_role
from py_authz.control_plane.deps import (
    get_job_runner,
    get_job_store,
    get_migration_concurrency,
    get_migration_manager,
    get_tenant_store,
)
from py_authz.control_plane.errors import public_message
from py_authz.control_plane.jobs import Job, JobConflict, JobRunner, JobStore
from py_authz.control_plane.responses import JobList, JobOut, MigrationDryRunOut
from py_authz.control_plane.schemas import MAX_PAGE_SIZE, MigrationRequest
from py_authz.control_plane.scopes import Scope
from py_authz.control_plane.throttle import expensive
from py_authz.core.exceptions import InvalidAuthzRequest
from py_authz.core.migrations_manager import MigrationManager

router = APIRouter(prefix="/migrations", tags=["migrations"])

#: Migrating across tenants is a system-wide action — an individual
#: tenant admin doesn't get to trigger a rollout naming *other* tenants,
#: and "all tenants" has no single tenant to scope a `tenant_role` check
#: to anyway.
_require_operator = require_system_role("operator", scope=Scope.MIGRATIONS_WRITE)
_require_auditor = require_system_role("auditor", scope=Scope.MIGRATIONS_READ)

_JOB_KIND = "migrate"


async def _resolve_tenant_ids(body: MigrationRequest, tenant_store) -> list[str]:
    if body.all_tenants:
        return await tenant_store.list_tenant_ids()
    if body.tenant_ids:
        return body.tenant_ids
    raise InvalidAuthzRequest("Either all_tenants=true or a non-empty tenant_ids list is required")


@router.post(
    "", response_model=JobOut | MigrationDryRunOut, dependencies=[Depends(_require_operator)]
)
@expensive
async def start_migration(
    body: MigrationRequest,
    principal: CurrentPrincipal = Depends(_require_operator),
    migration_manager: MigrationManager = Depends(get_migration_manager),
    tenant_store=Depends(get_tenant_store),
    job_runner: JobRunner = Depends(get_job_runner),
    concurrency: int = Depends(get_migration_concurrency),
) -> dict:
    """
    `dry_run=true` runs synchronously (a dry run is read-only and bounded
    by the same concurrency `MigrationManager.dry_run_batch()` already
    uses — no need for the job machinery just to preview). Otherwise
    returns a `pending` job immediately; poll `GET /migrations/{job_id}`.
    409 if an unfinished migration covers any of the same tenants.
    """
    tenant_ids = await _resolve_tenant_ids(body, tenant_store)

    if body.dry_run:
        batch = await migration_manager.dry_run_batch(tenant_ids, concurrency=concurrency)
        return {
            "dry_run": True,
            "would_change": batch.would_change,
            # REL3-9: per-tenant failures are reported, not a raw 500. The
            # error *type* only — exception text can carry internal URLs.
            "failed": {tid: type(exc).__name__ for tid, exc in batch.failed.items()},
        }

    async def work() -> dict:
        batch = await migration_manager.migrate_all(tenant_ids, concurrency=concurrency)
        return {
            "succeeded": batch.succeeded,
            # `migrate_all` logs each one in full.
            "failed": {tid: public_message(exc) for tid, exc in batch.failed.items()},
        }

    def overlaps(other: Job) -> bool:
        return not set(tenant_ids).isdisjoint((other.params or {}).get("tenant_ids", []))

    try:
        job = await job_runner.submit(
            kind=_JOB_KIND,
            params={"tenant_ids": tenant_ids, "all_tenants": body.all_tenants},
            initiated_by=principal.identity.id,
            work=work,
            conflicts=overlaps,
        )
    except JobConflict as exc:
        raise HTTPException(
            409,
            f"Migration {exc.job.id} is still running for some of these tenants. "
            "Wait for it to finish, then try again.",
        ) from exc
    return job.to_dict()


@router.get("/{job_id}", response_model=JobOut, dependencies=[Depends(_require_auditor)])
async def get_migration_job(job_id: str, job_store: JobStore = Depends(get_job_store)) -> dict:
    job = await job_store.get(job_id)
    # Other job kinds have their own routes and scopes (CP-20).
    if job is None or job.kind != _JOB_KIND:
        raise HTTPException(status_code=404, detail=f"No such job: {job_id}")
    return job.to_dict()


@router.get("", response_model=JobList, dependencies=[Depends(_require_auditor)])
async def list_migration_jobs(
    limit: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    job_store: JobStore = Depends(get_job_store),
) -> dict:
    jobs = await job_store.list(kind=_JOB_KIND, limit=limit, offset=offset)
    return {"items": [j.to_dict() for j in jobs]}
