import "server-only";

import { apiFetch } from "./api";
import type { Session } from "./session";
import type { TenantList } from "./types";

/** The API's per-request cap (`MAX_PAGE_SIZE`). */
export const TENANT_PAGE_MAX = 500;
/** Safety stop for pickers; past this a picker should become a search box. */
const PICKER_LIMIT = 5000;

/**
 * Every tenant ID, for the tenant pickers (DX3-14). Pages through the
 * list instead of asking for one hard-coded `limit=500`, which silently
 * dropped tenant 501 onwards.
 */
export async function listAllTenantIds(session?: Session): Promise<string[]> {
  const ids: string[] = [];
  for (let offset = 0; offset < PICKER_LIMIT; offset += TENANT_PAGE_MAX) {
    const page = await apiFetch<TenantList>("/api/v1/tenants", {
      session,
      searchParams: { limit: TENANT_PAGE_MAX, offset },
    });
    ids.push(...page.items);
    const total = page.total ?? undefined;
    if (page.items.length < TENANT_PAGE_MAX || (total !== undefined && ids.length >= total)) break;
  }
  return ids;
}
