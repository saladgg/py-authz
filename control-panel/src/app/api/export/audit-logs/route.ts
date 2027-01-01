import { unstable_rethrow } from "next/navigation";
import type { NextRequest } from "next/server";

import { readAuditExport } from "@/lib/audit-export";
import { toCsv } from "@/lib/csv";
import { publicErrorMessage, publicErrorStatus } from "@/lib/errors";
import { getValidSessionForAction } from "@/lib/session";
import type { AuditLogEntry } from "@/lib/types";

export const dynamic = "force-dynamic";

/**
 * CSV/JSON export for the Audit Log screen (CP-14). A Route Handler
 * (not a Server Action) because the result needs to be a real file
 * download with a `Content-Disposition` header, which a Server Action's
 * return value can't produce directly.
 */
export async function GET(request: NextRequest) {
  const session = await getValidSessionForAction();
  if (!session) {
    // A Route Handler serving a download shouldn't redirect a `fetch`/
    // link click into an HTML login page — a clean 401 is more useful to
    // whatever's on the other end (a browser navigation still shows
    // *something* readable).
    return new Response("Not authenticated", { status: 401 });
  }
  const format = request.nextUrl.searchParams.get("format") === "json" ? "json" : "csv";
  const filters = Object.fromEntries(
    ["tenant_id", "user_id", "action", "resource", "allowed", "since", "until"]
      .map((key) => [key, request.nextUrl.searchParams.get(key) ?? undefined])
      .filter(([, value]) => value !== undefined),
  );

  let items: AuditLogEntry[];
  try {
    items = await readAuditExport(session, filters);
  } catch (error) {
    unstable_rethrow(error);
    return new Response(publicErrorMessage(error), { status: publicErrorStatus(error) });
  }

  const filename = `audit-log.${format}`;

  if (format === "json") {
    return new Response(JSON.stringify(items, null, 2), {
      headers: {
        "Content-Type": "application/json",
        "Content-Disposition": `attachment; filename="${filename}"`,
      },
    });
  }

  return new Response(toCsv(items as unknown as Record<string, unknown>[], CSV_COLUMNS), {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="${filename}"`,
    },
  });
}

const CSV_COLUMNS = [
  "id",
  "timestamp",
  "tenant_id",
  "user_id",
  "action",
  "resource",
  "allowed",
  "reason",
  "request_id",
] as const;
