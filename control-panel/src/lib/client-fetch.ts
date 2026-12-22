import type { ListResponse, MigrationJob, OnboardingJob, RoleGrant, TupleReadResult } from "./types";

export type ReadResult<T> = { success: true; data: T } | { success: false; error: string; status: number };

/**
 * Browser-side GET against this app's own Route Handlers (`app/api/*`).
 * Same result shape as a Server Action's `ActionResult`, so callers
 * handle both alike. A 401 sends the browser to `/login`.
 */
export async function readJson<T>(
  path: string,
  params?: Record<string, string | undefined>,
): Promise<ReadResult<T>> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value) query.set(key, value);
  }
  const url = query.size ? `${path}?${query}` : path;
  let res: Response;
  try {
    res = await fetch(url, { cache: "no-store", headers: { Accept: "application/json" } });
  } catch {
    return { success: false, error: "Network error — check your connection.", status: 0 };
  }
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    // Non-JSON (an HTML error page from a proxy): fall through.
  }
  if (res.ok) return { success: true, data: body as T };
  if (res.status === 401 && typeof window !== "undefined") {
    // A full navigation on purpose: drop all client state with the session.
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination
    window.location.assign("/login?error=session_expired");
  }
  const detail =
    body && typeof body === "object" && "detail" in body && typeof body.detail === "string"
      ? body.detail
      : `Request failed (${res.status}).`;
  return { success: false, error: detail, status: res.status };
}

export const getMigrationJob = (jobId: string) =>
  readJson<MigrationJob>(`/api/migrations/${encodeURIComponent(jobId)}`);

export const getOnboardingJob = (jobId: string) =>
  readJson<OnboardingJob>(`/api/onboarding/jobs/${encodeURIComponent(jobId)}`);

export const listRoles = (scope: "system" | "tenant", tenantId?: string) =>
  readJson<ListResponse<RoleGrant>>("/api/roles", { scope, tenant_id: tenantId });

export const listTuples = (
  tenantId: string,
  filters: { user?: string; relation?: string; object?: string; continuation_token?: string },
) => readJson<TupleReadResult>(`/api/tenants/${encodeURIComponent(tenantId)}/tuples`, filters);
