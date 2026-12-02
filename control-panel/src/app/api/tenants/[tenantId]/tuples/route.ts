import type { NextRequest } from "next/server";

import { pickParams, proxyRead } from "@/lib/route-handler";

export const dynamic = "force-dynamic";

/** `?user=&relation=&object=&continuation_token=` — the Relationship Explorer. */
export async function GET(request: NextRequest, ctx: RouteContext<"/api/tenants/[tenantId]/tuples">) {
  const { tenantId } = await ctx.params;
  return proxyRead(
    `/api/v1/tenants/${encodeURIComponent(tenantId)}/tuples`,
    pickParams(request.nextUrl, ["user", "relation", "object", "continuation_token"]),
  );
}
