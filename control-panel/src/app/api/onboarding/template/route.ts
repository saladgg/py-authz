import { unstable_rethrow } from "next/navigation";
import type { NextRequest } from "next/server";

import { apiFetchText } from "@/lib/api";
import { publicErrorMessage, publicErrorStatus } from "@/lib/errors";
import { getValidSessionForAction } from "@/lib/session";

export const dynamic = "force-dynamic";

/** Starter-template download (CP-20). A Route Handler, like the audit
 * export, because the browser has to receive a file. */
export async function GET(request: NextRequest) {
  const session = await getValidSessionForAction();
  if (!session) return new Response("Not authenticated", { status: 401 });

  const format = request.nextUrl.searchParams.get("format") === "json" ? "json" : "yaml";
  try {
    const template = await apiFetchText("/api/v1/onboarding/template", {
      session,
      searchParams: { format },
    });
    return new Response(template, {
      headers: {
        "Content-Type": `application/${format}; charset=utf-8`,
        "Content-Disposition": `attachment; filename="tenant-template.${format}"`,
        "Cache-Control": "no-store",
      },
    });
  } catch (error) {
    unstable_rethrow(error);
    return new Response(publicErrorMessage(error), { status: publicErrorStatus(error) });
  }
}
