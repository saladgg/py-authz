import { ApiError } from "./api";
import { TIMEOUT_ERROR, UNREACHABLE_ERROR } from "./error-messages";

/** What the browser is told when the cause isn't something it should see. */
export const GENERIC_ERROR = "The control-plane API couldn't complete the request. Try again shortly.";
export { TIMEOUT_ERROR, UNREACHABLE_ERROR };

/**
 * Turn any thrown value into a message that is safe to send to the
 * browser (ARCH3-18). A 4xx `ApiError` carries the API's own curated
 * `detail` (validation errors, "not found", "forbidden"), so it is passed
 * through. Everything else — a 5xx, a network failure (`ECONNREFUSED`
 * naming the internal API host), a JSON parse error — is logged
 * server-side and replaced by a generic message.
 */
export function publicErrorMessage(error: unknown): string {
  if (error instanceof ApiError && error.status < 500) return error.message;
  console.error("control-plane request failed", error);
  if (error instanceof ApiError && error.status === 502) return UNREACHABLE_ERROR;
  if (error instanceof ApiError && error.status === 504) return TIMEOUT_ERROR;
  return GENERIC_ERROR;
}

/** HTTP status a Route Handler should answer with for `error`. */
export function publicErrorStatus(error: unknown): number {
  if (error instanceof ApiError) return error.status;
  return 502;
}
