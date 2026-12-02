import "server-only";
import { redirect, unstable_rethrow } from "next/navigation";

import { ApiError } from "./api";
import { publicErrorMessage } from "./errors";

export type Loaded<T> =
  | { ok: true; data: T }
  | { ok: false; status: number; error: string };

/**
 * Await a page's API read without letting a failure pass for empty data
 * (DX3-14). Pages used to `.catch(() => ({ items: [] }))`, so a 500
 * looked like "no tenants". The result keeps the status so the page can
 * show an inline Alert (a role hint on 403, a browser-safe message
 * otherwise). A 401 means the session was rejected: go sign in again.
 */
export async function load<T>(request: Promise<T>): Promise<Loaded<T>> {
  let result: Loaded<T>;
  try {
    result = { ok: true, data: await request };
  } catch (error) {
    // Next's own control flow (a `redirect()` from `requireSession()`,
    // the dynamic-rendering bailout) must propagate, not become a Loaded.
    unstable_rethrow(error);
    const status = error instanceof ApiError ? error.status : 502;
    result = { ok: false, status, error: publicErrorMessage(error) };
  }
  // Outside the try: `redirect()` works by throwing.
  if (!result.ok && result.status === 401) redirect("/login?error=session_expired");
  return result;
}
