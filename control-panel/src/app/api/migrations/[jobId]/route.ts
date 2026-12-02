import type { NextRequest } from "next/server";

import { proxyRead } from "@/lib/route-handler";

export const dynamic = "force-dynamic";

/** Polled by `JobStatusPoller` every 2 s. */
export async function GET(_request: NextRequest, ctx: RouteContext<"/api/migrations/[jobId]">) {
  const { jobId } = await ctx.params;
  return proxyRead(`/api/v1/migrations/${encodeURIComponent(jobId)}`);
}
