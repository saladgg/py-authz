"""
Response models for the control-plane API (ARCH3-18).

Routes used to return untyped `dict`s, so `/openapi.json` described no
response shapes and the control panel hand-mirrored them in
`lib/types.ts`, which had already drifted (operator ids typed as strings,
a health status the API no longer returns). Every route now declares one
of these as its `response_model`; the panel generates its types from the
schema (`pnpm gen:types`) and CI fails when the two disagree.

Timestamps stay ISO-8601 strings, exactly as the routes always emitted.
"""

from typing import Any, Literal

from pydantic import BaseModel

Role = Literal["owner", "admin", "operator", "auditor", "viewer"]


class LivenessOut(BaseModel):
    status: Literal["ok"]


class ReadinessOut(BaseModel):
    status: Literal["ok", "unavailable"]
    #: Check name -> "ok" | "unavailable" (never exception text).
    checks: dict[str, Literal["ok", "unavailable"]]


class DurationSummary(BaseModel):
    count: int
    sum: float
    avg: float


class MetricsOut(BaseModel):
    counters: dict[str, float]
    durations: dict[str, DurationSummary]


class PrincipalOut(BaseModel):
    id: str
    #: From an operator's token, to show instead of `id`. Not an identifier.
    email: str | None
    kind: Literal["operator", "service_account"]
    #: A service account's scopes; `None` for an operator.
    scopes: list[str] | None
    system_role: Role | None


class ServiceAccountOut(BaseModel):
    id: str
    name: str
    description: str | None
    scopes: list[str]
    created_by: str | None
    created_at: str
    last_used_at: str | None
    revoked_at: str | None


class ServiceAccountWithSecretOut(ServiceAccountOut):
    #: Shown once, at creation or rotation.
    secret: str


class ServiceAccountList(BaseModel):
    items: list[ServiceAccountOut]


class ServiceAccountRevokeOut(BaseModel):
    status: Literal["revoked"]
    id: str
    roles_removed: int


class OperatorOut(BaseModel):
    id: int
    subject: str
    email: str | None
    created_at: str


class OperatorList(BaseModel):
    items: list[OperatorOut]


class RoleGrantOut(BaseModel):
    subject: str
    role: Role


class RoleGrantList(BaseModel):
    items: list[RoleGrantOut]


class RoleChangeOut(BaseModel):
    status: Literal["granted", "revoked"]
    subject: str
    subject_kind: Literal["user", "service_account"]
    role: str
    scope: str
    tenant_id: str | None


class TenantOut(BaseModel):
    tenant_id: str
    store_id: str


class TenantList(BaseModel):
    items: list[str]
    #: Every tenant, for paging with `limit`/`offset` (DX3-14); `None`
    #: when the tenant store can't count.
    total: int | None = None


class TenantDeprovisionOut(BaseModel):
    status: Literal["deprovisioned"]
    tenant_id: str
    roles_removed: int
    cache_entries_deleted: int
    #: Keycloak groups and realm roles deleted with the tenant.
    keycloak_removed: list[str]
    #: What may need cleaning up by hand.
    warnings: list[str]


class ModelSyncOut(BaseModel):
    tenant_id: str
    model_id: str
    changed: bool


class ModelDryRunOut(BaseModel):
    tenant_id: str
    dry_run: Literal[True]
    would_change: bool


class ModelVersionOut(BaseModel):
    id: int
    tenant_id: str | None
    model_id: str
    change_summary: str | None
    created_by: str | None
    created_at: str


class ModelVersionList(BaseModel):
    items: list[ModelVersionOut]


class ModelRollbackOut(BaseModel):
    tenant_id: str
    model_id: str
    rolled_back_to_version: int


JobStatus = Literal["pending", "running", "succeeded", "partial", "failed", "cancelled"]


class JobOut(BaseModel):
    id: str
    kind: str
    status: JobStatus
    params: dict[str, Any] | None
    result: dict[str, Any] | None
    initiated_by: str | None
    started_at: str | None
    finished_at: str | None
    created_at: str


class JobList(BaseModel):
    items: list[JobOut]


class OnboardingIssueOut(BaseModel):
    severity: Literal["error", "warning"]
    code: str
    message: str
    #: Where in the template (`users[2].email`), and its line.
    path: str
    line: int | None


class OnboardingActionOut(BaseModel):
    kind: str
    target: str
    status: Literal["create", "exists"]
    detail: str


class OnboardingPreviewOut(BaseModel):
    """`plan_hash` is null exactly when the template can't be applied."""

    valid: bool
    tenant_id: str | None
    tenant_exists: bool
    plan_hash: str | None
    issues: list[OnboardingIssueOut]
    actions: list[OnboardingActionOut]
    #: Whether this deployment creates Keycloak accounts, groups and roles.
    keycloak_enabled: bool


class MigrationDryRunOut(BaseModel):
    dry_run: Literal[True]
    would_change: dict[str, bool]
    #: Tenant -> error type name (never exception text).
    failed: dict[str, str]


class AuditLogOut(BaseModel):
    id: int
    timestamp: str
    tenant_id: str | None
    store_id: str | None = None
    user_id: str
    action: str
    resource: str
    allowed: bool
    reason: str | None
    reason_data: Any
    request_id: str | None


class AuditLogPage(BaseModel):
    items: list[AuditLogOut]
    #: Pass back as `cursor` for the next (older) page; `None` at the end.
    next_cursor: str | None


class TupleOut(BaseModel):
    user: str
    relation: str
    object: str
    timestamp: str | None = None


class TuplePage(BaseModel):
    tuples: list[TupleOut]
    continuation_token: str | None = None


class TupleChangeOut(BaseModel):
    status: Literal["granted", "revoked"]
    user: str
    relation: str
    object: str


class CacheStatsOut(BaseModel):
    key_count: int


class CacheInvalidateOut(BaseModel):
    status: Literal["invalidated"]
    mode: Literal["key", "user", "tenant"]
    #: Entries removed (not reported for a single-key delete).
    deleted: int | None = None
