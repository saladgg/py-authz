"""Tenant onboarding from a template (CP-20): download, preview, apply."""

from dataclasses import asdict
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from py_authz.control_plane.auth import CurrentPrincipal, require_system_role
from py_authz.control_plane.deps import (
    get_job_runner,
    get_job_store,
    get_model_lifecycle,
    get_onboarding_planner,
    get_onboarding_provisioner,
)
from py_authz.control_plane.jobs import JobRunner, JobStore
from py_authz.control_plane.onboarding.planner import OnboardingPlanner
from py_authz.control_plane.onboarding.provisioner import PLAN_CHANGED, OnboardingProvisioner
from py_authz.control_plane.onboarding.template import render_json, render_yaml
from py_authz.control_plane.responses import JobList, JobOut, OnboardingPreviewOut
from py_authz.control_plane.schemas import (
    MAX_PAGE_SIZE,
    OnboardingApplyRequest,
    OnboardingPreviewRequest,
)
from py_authz.control_plane.scopes import Scope
from py_authz.control_plane.throttle import expensive
from py_authz.core.model_lifecycle import ModelLifecycle

router = APIRouter(prefix="/onboarding", tags=["onboarding"])

#: Enough to create a tenant, as for `POST /tenants`. The planner requires
#: more for what else a template does (see `_check_permissions`).
_require_operator = require_system_role("operator", scope=Scope.TENANTS_WRITE)

_JOB_KIND = "onboard"


@router.get(
    "/template",
    response_class=Response,
    responses={200: {"content": {"application/yaml": {}, "application/json": {}}}},
    dependencies=[Depends(_require_operator)],
)
async def download_template(
    format: Literal["yaml", "json"] = "yaml",
    lifecycle: ModelLifecycle = Depends(get_model_lifecycle),
) -> Response:
    """A starter template using this deployment's own model. The YAML one
    documents every section."""
    render = render_yaml if format == "yaml" else render_json
    return Response(
        render(lifecycle.build()),
        media_type=f"application/{format}",
        headers={"Content-Disposition": f'attachment; filename="tenant-template.{format}"'},
    )


@router.post("/preview", response_model=OnboardingPreviewOut)
@expensive
async def preview(
    body: OnboardingPreviewRequest,
    principal: CurrentPrincipal = Depends(_require_operator),
    planner: OnboardingPlanner = Depends(get_onboarding_planner),
) -> dict:
    """Validate a template and list what applying it would do. Writes
    nothing. An invalid template is a normal (200) answer with `issues`."""
    plan = await planner.plan(body.template, principal)
    return {
        "valid": plan.valid,
        "tenant_id": plan.tenant_id,
        "tenant_exists": plan.store_id is not None,
        "plan_hash": plan.digest,
        "issues": [asdict(issue) for issue in plan.log.sorted()],
        "actions": [
            {"kind": a.kind, "target": a.target, "status": a.status, "detail": a.detail}
            for a in plan.actions
        ],
        "keycloak_enabled": planner.keycloak is not None,
    }


@router.post("/apply", response_model=JobOut)
@expensive
async def apply(
    body: OnboardingApplyRequest,
    principal: CurrentPrincipal = Depends(_require_operator),
    planner: OnboardingPlanner = Depends(get_onboarding_planner),
    provisioner: OnboardingProvisioner = Depends(get_onboarding_provisioner),
    job_runner: JobRunner = Depends(get_job_runner),
) -> dict:
    """Start the previewed onboarding as a background job. If any step
    fails, everything this job created is undone."""
    plan = await planner.plan(body.template, principal)
    tenant_id = plan.tenant_id
    if tenant_id is None or not plan.valid:
        raise HTTPException(422, "The template has errors. Preview it to see them")
    if plan.digest != body.plan_hash:
        raise HTTPException(409, PLAN_CHANGED)

    async def work() -> dict:
        return await provisioner.apply(
            body.template,
            tenant_id=tenant_id,
            digest=body.plan_hash,
            reason=body.reason,
            principal=principal,
        )

    job = await job_runner.submit(
        kind=_JOB_KIND,
        # Not the template: it holds names and email addresses.
        params={"tenant_id": tenant_id, "reason": body.reason},
        initiated_by=principal.identity.id,
        work=work,
    )
    return job.to_dict()


@router.get("/jobs/{job_id}", response_model=JobOut, dependencies=[Depends(_require_operator)])
async def get_onboarding_job(job_id: str, job_store: JobStore = Depends(get_job_store)) -> dict:
    job = await job_store.get(job_id)
    if job is None or job.kind != _JOB_KIND:
        raise HTTPException(status_code=404, detail=f"No such job: {job_id}")
    return job.to_dict()


@router.get("/jobs", response_model=JobList, dependencies=[Depends(_require_operator)])
async def list_onboarding_jobs(
    limit: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    job_store: JobStore = Depends(get_job_store),
) -> dict:
    jobs = await job_store.list(kind=_JOB_KIND, limit=limit, offset=offset)
    return {"items": [j.to_dict() for j in jobs]}
