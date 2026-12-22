"use server";

import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";

import { apiAction } from "./api";
import { publicErrorMessage } from "./errors";
import type {
  DryRunResult,
  MigrationJob,
  ModelSyncResult,
  OnboardingJob,
  OnboardingPreview,
  ServiceAccountWithSecret,
  SubjectKind,
  Tenant,
  TenantDeprovisionResult,
} from "./types";

export type ActionResult<T> = { success: true; data: T } | { success: false; error: string };

async function run<T>(fn: () => Promise<T>): Promise<ActionResult<T>> {
  try {
    return { success: true, data: await fn() };
  } catch (error) {
    unstable_rethrow(error);
    // ARCH3-18: never forward a raw `error.message` (it can name the
    // internal API host or carry `ECONNREFUSED` details).
    return { success: false, error: publicErrorMessage(error) };
  }
}

// -------------------------------------------------------------------
// Tenants (CP-4)
// -------------------------------------------------------------------

export async function createTenant(tenantId: string): Promise<ActionResult<Tenant>> {
  const result = await run(() =>
    apiAction<Tenant>("/api/v1/tenants", { method: "POST", body: { tenant_id: tenantId } }),
  );
  if (result.success) revalidatePath("/tenants");
  return result;
}

export async function provisionTenant(tenantId: string): Promise<ActionResult<Tenant>> {
  const result = await run(() =>
    apiAction<Tenant>(`/api/v1/tenants/${encodeURIComponent(tenantId)}/provision`, {
      method: "POST",
    }),
  );
  if (result.success) revalidatePath(`/tenants/${tenantId}`);
  return result;
}

export async function deprovisionTenant(
  tenantId: string,
): Promise<ActionResult<TenantDeprovisionResult> & { warnings?: string[] }> {
  const result = await run(() =>
    apiAction<TenantDeprovisionResult>(`/api/v1/tenants/${encodeURIComponent(tenantId)}`, {
      method: "DELETE",
    }),
  );
  if (!result.success) return result;
  revalidatePath("/tenants");
  return { ...result, warnings: result.data.warnings };
}

// -------------------------------------------------------------------
// Models (CP-6)
// -------------------------------------------------------------------

export async function syncModel(
  tenantId: string,
  dryRun: boolean,
): Promise<ActionResult<ModelSyncResult | DryRunResult>> {
  const result = await run(() =>
    apiAction<ModelSyncResult>("/api/v1/models/sync", {
      method: "POST",
      searchParams: { tenant_id: tenantId, dry_run: dryRun },
    }),
  );
  if (result.success && !dryRun) {
    revalidatePath(`/tenants/${tenantId}`);
    revalidatePath("/models");
  }
  return result;
}

export async function rollbackModel(
  tenantId: string,
  versionId: number,
): Promise<ActionResult<ModelSyncResult>> {
  const result = await run(() =>
    apiAction<ModelSyncResult>(`/api/v1/tenants/${encodeURIComponent(tenantId)}/models/rollback`, {
      method: "POST",
      body: { version_id: versionId },
    }),
  );
  if (result.success) revalidatePath("/models");
  return result;
}

// -------------------------------------------------------------------
// Migrations (CP-7)
// -------------------------------------------------------------------

export async function startMigration(args: {
  dryRun: boolean;
  allTenants: boolean;
  tenantIds?: string[];
}): Promise<ActionResult<MigrationJob | DryRunResult>> {
  const result = await run(() =>
    apiAction<MigrationJob>("/api/v1/migrations", {
      method: "POST",
      body: { dry_run: args.dryRun, all_tenants: args.allTenants, tenant_ids: args.tenantIds },
    }),
  );
  if (result.success) revalidatePath("/migrations");
  return result;
}

// -------------------------------------------------------------------
// Tenant onboarding (CP-20)
// -------------------------------------------------------------------

/** Writes nothing; an action because the template goes in a POST body. */
export async function previewOnboarding(
  template: string,
): Promise<ActionResult<OnboardingPreview>> {
  return run(() =>
    apiAction<OnboardingPreview>("/api/v1/onboarding/preview", {
      method: "POST",
      body: { template },
    }),
  );
}

export async function applyOnboarding(args: {
  template: string;
  planHash: string;
  reason: string;
}): Promise<ActionResult<OnboardingJob>> {
  return run(() =>
    apiAction<OnboardingJob>("/api/v1/onboarding/apply", {
      method: "POST",
      body: { template: args.template, plan_hash: args.planHash, reason: args.reason },
    }),
  );
}

// -------------------------------------------------------------------
// Service accounts (CP-3)
// -------------------------------------------------------------------

export async function createServiceAccount(args: {
  name: string;
  description: string;
  scopes: string[];
}): Promise<ActionResult<ServiceAccountWithSecret>> {
  const result = await run(() =>
    apiAction<ServiceAccountWithSecret>("/api/v1/service-accounts", {
      method: "POST",
      body: { name: args.name, description: args.description || null, scopes: args.scopes },
    }),
  );
  if (result.success) revalidatePath("/service-accounts");
  return result;
}

export async function rotateServiceAccount(
  id: string,
): Promise<ActionResult<ServiceAccountWithSecret>> {
  const result = await run(() =>
    apiAction<ServiceAccountWithSecret>(`/api/v1/service-accounts/${encodeURIComponent(id)}/rotate`, {
      method: "POST",
    }),
  );
  if (result.success) revalidatePath("/service-accounts");
  return result;
}

export async function revokeServiceAccount(id: string): Promise<ActionResult<{ status: string }>> {
  const result = await run(() =>
    apiAction<{ status: string }>(`/api/v1/service-accounts/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  );
  if (result.success) revalidatePath("/service-accounts");
  return result;
}

// -------------------------------------------------------------------
// Operators & roles
// -------------------------------------------------------------------

interface RoleAssignmentArgs {
  subject: string;
  /** `service_account` grants to `service_account:<sa_id>` (SEC3-3). */
  subjectKind?: SubjectKind;
  scope: "system" | "tenant";
  tenantId?: string;
  role: string;
}

export async function grantRole(
  args: RoleAssignmentArgs,
): Promise<ActionResult<{ status: string }>> {
  const result = await run(() =>
    apiAction<{ status: string }>("/api/v1/operators/roles", {
      method: "POST",
      body: {
        subject: args.subject,
        subject_kind: args.subjectKind ?? "user",
        scope: args.scope,
        tenant_id: args.tenantId,
        role: args.role,
      },
    }),
  );
  if (result.success) revalidatePath("/operators");
  return result;
}

export async function revokeRole(
  args: RoleAssignmentArgs,
): Promise<ActionResult<{ status: string }>> {
  const result = await run(() =>
    apiAction<{ status: string }>("/api/v1/operators/roles", {
      method: "DELETE",
      body: {
        subject: args.subject,
        subject_kind: args.subjectKind ?? "user",
        scope: args.scope,
        tenant_id: args.tenantId,
        role: args.role,
      },
    }),
  );
  if (result.success) revalidatePath("/operators");
  return result;
}

// -------------------------------------------------------------------
// Relationship explorer: manual grant/revoke (CP-8)
// -------------------------------------------------------------------

interface GrantRevokeTupleArgs {
  tenantId: string;
  user: string;
  relation: string;
  objectType: string;
  objectId: string;
  reason: string;
}

export async function grantTuple(
  args: GrantRevokeTupleArgs,
): Promise<ActionResult<{ status: string }>> {
  const result = await run(() =>
    apiAction<{ status: string }>(`/api/v1/tenants/${encodeURIComponent(args.tenantId)}/grants`, {
      method: "POST",
      body: {
        user: args.user,
        relation: args.relation,
        object: { type: args.objectType, id: args.objectId },
        reason: args.reason,
      },
    }),
  );
  if (result.success) revalidatePath("/explorer");
  return result;
}

export async function revokeTuple(
  args: GrantRevokeTupleArgs,
): Promise<ActionResult<{ status: string }>> {
  const result = await run(() =>
    apiAction<{ status: string }>(`/api/v1/tenants/${encodeURIComponent(args.tenantId)}/revokes`, {
      method: "POST",
      body: {
        user: args.user,
        relation: args.relation,
        object: { type: args.objectType, id: args.objectId },
        reason: args.reason,
      },
    }),
  );
  if (result.success) revalidatePath("/explorer");
  return result;
}

// -------------------------------------------------------------------
// Cache (CP-9)
// -------------------------------------------------------------------

export async function invalidateCache(args: {
  key?: string;
  tenantId?: string;
  userId?: string;
}): Promise<ActionResult<{ status: string; deleted?: number }>> {
  const result = await run(() =>
    apiAction<{ status: string; deleted?: number }>("/api/v1/cache/invalidate", {
      method: "POST",
      body: { key: args.key || undefined, tenant_id: args.tenantId || undefined, user_id: args.userId || undefined },
    }),
  );
  if (result.success) revalidatePath("/cache");
  return result;
}
