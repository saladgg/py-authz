import "server-only";

import { apiFetch } from "./api";
import type { Session } from "./session";
import type { AuditLogEntry, AuditLogPage } from "./types";

/** The API's own ceiling for one page (`MAX_PAGE_SIZE`). */
const PAGE_SIZE = 500;
export const EXPORT_ROW_LIMIT = 2000;

/**
 * The newest `EXPORT_ROW_LIMIT` matching entries. The export used to ask
 * for all of them in one request; once the API capped `limit` at 500 that
 * became a 422, and every export failed.
 */
export async function readAuditExport(
  session: Session,
  filters: Record<string, string | undefined>,
): Promise<AuditLogEntry[]> {
  const rows: AuditLogEntry[] = [];
  let cursor: string | undefined;
  do {
    const page = await apiFetch<AuditLogPage>("/api/v1/audit-logs", {
      session,
      searchParams: { ...filters, limit: PAGE_SIZE, cursor },
    });
    rows.push(...page.items);
    cursor = page.next_cursor ?? undefined;
  } while (cursor && rows.length < EXPORT_ROW_LIMIT);
  return rows.slice(0, EXPORT_ROW_LIMIT);
}
