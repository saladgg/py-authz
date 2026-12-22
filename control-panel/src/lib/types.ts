/**
 * Response types for the control-plane API, derived from its OpenAPI
 * schema (ARCH3-18). `api-schema.ts` is generated — run `pnpm gen:types`
 * after `make openapi` whenever a route's `response_model` changes; CI
 * fails if either file is stale. This file only gives the generated
 * schemas the short names the screens use.
 */
import type { components } from "./api-schema";

type Schemas = components["schemas"];

export type Role = NonNullable<Schemas["PrincipalOut"]["system_role"]>;

export const ROLE_CHAIN: Role[] = ["owner", "admin", "operator", "auditor", "viewer"];

export type Principal = Schemas["PrincipalOut"];
export type HealthStatus = Schemas["ReadinessOut"];
export type MetricsSnapshot = Schemas["MetricsOut"];
export type Tenant = Schemas["TenantOut"];
export type TenantList = Schemas["TenantList"];
export type ServiceAccount = Schemas["ServiceAccountOut"];
export type ServiceAccountWithSecret = Schemas["ServiceAccountWithSecretOut"];
export type Operator = Schemas["OperatorOut"];
export type RoleGrant = Schemas["RoleGrantOut"];
export type ModelVersion = Schemas["ModelVersionOut"];
export type ModelSyncResult = Schemas["ModelSyncOut"];
export type ModelDryRunResult = Schemas["ModelDryRunOut"];
export type MigrationJob = Schemas["JobOut"];
export type OnboardingPreview = Schemas["OnboardingPreviewOut"];
export type OnboardingIssue = Schemas["OnboardingIssueOut"];
export type OnboardingAction = Schemas["OnboardingActionOut"];
export type OnboardingJob = Schemas["JobOut"];
export type DryRunResult = Schemas["MigrationDryRunOut"];
export type AuditLogEntry = Schemas["AuditLogOut"];
export type AuditLogPage = Schemas["AuditLogPage"];
export type RelationshipTuple = Schemas["TupleOut"];
export type TupleReadResult = Schemas["TuplePage"];
export type CacheStats = Schemas["CacheStatsOut"];
export type CacheInvalidateResult = Schemas["CacheInvalidateOut"];
export type RoleChangeResult = Schemas["RoleChangeOut"];
export type TupleChangeResult = Schemas["TupleChangeOut"];
export type TenantDeprovisionResult = Schemas["TenantDeprovisionOut"];
export type ServiceAccountRevokeResult = Schemas["ServiceAccountRevokeOut"];

/** Who a role is granted to — `user:<sub>` or `service_account:<sa_id>`
 * (SEC3-3). */
export type SubjectKind = Schemas["RoleChangeOut"]["subject_kind"];

/** Any `{ items: [...] }` list response. */
export interface ListResponse<T> {
  items: T[];
}
