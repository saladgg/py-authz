import "server-only";
import { unstable_rethrow } from "next/navigation";

import { apiFetch } from "./api";
import { publicErrorMessage, publicErrorStatus } from "./errors";
import { getValidSessionForAction } from "./session";

/**
 * Proxy one read-only GET to the control-plane API from a Route Handler
 * (ARCH3-18). Reads and polling live here rather than in Server Actions:
 * Next runs Server Actions one at a time per client, so a 2-second job
 * poller going through an action queued every mutation behind it.
 *
 * Answers `{ detail }` JSON on failure, with a browser-safe message.
 */
export async function proxyRead(
  path: string,
  searchParams?: Record<string, string | undefined>,
): Promise<Response> {
  const session = await getValidSessionForAction();
  if (!session) {
    return Response.json({ detail: "Session expired — please sign in again." }, { status: 401 });
  }
  try {
    const data = await apiFetch<unknown>(path, { session, searchParams });
    return Response.json(data, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    unstable_rethrow(error);
    return Response.json(
      { detail: publicErrorMessage(error) },
      { status: publicErrorStatus(error) },
    );
  }
}

/** Pick the named query parameters (empty strings count as absent). */
export function pickParams(
  url: URL,
  names: readonly string[],
): Record<string, string | undefined> {
  return Object.fromEntries(names.map((n) => [n, url.searchParams.get(n) || undefined]));
}
