import type { NextRequest } from "next/server";

import { proxyRead } from "@/lib/route-handler";

export const dynamic = "force-dynamic";

/** Polled by the onboarding screen every 2 s. */
export async function GET(_request: NextRequest, ctx: RouteContext<"/api/onboarding/jobs/[jobId]">) {
  const { jobId } = await ctx.params;
  return proxyRead(`/api/v1/onboarding/jobs/${encodeURIComponent(jobId)}`);
}
