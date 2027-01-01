/** What the API's metrics mean (`py_authz/core/metrics.py`). */
const LABELS: Record<string, string> = {
  control_plane_requests_total: "API requests",
  authz_check_total: "Checks made",
  authz_allowed_total: "Checks allowed",
  authz_denied_total: "Checks denied",
  authz_cache_hit_total: "Answered from cache",
  authz_cache_miss_total: "Not in cache",
  authz_grant_total: "Grants",
  authz_revoke_total: "Revokes",
  control_plane_request_duration_ms: "API request",
  authz_check_duration_ms: "Permission check",
};

/** A metric this panel doesn't know is shown by its own name. */
export const metricLabel = (name: string): string => LABELS[name] ?? name;

/** `part` of `whole` as a percentage; `null` when there's nothing to divide. */
export function share(part: number, whole: number): string | null {
  if (whole <= 0) return null;
  const percent = (part / whole) * 100;
  if (percent > 0 && percent < 1) return "<1%";
  if (percent > 99 && percent < 100) return ">99%";
  return `${Math.round(percent)}%`;
}
