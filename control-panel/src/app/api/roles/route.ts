import type { NextRequest } from "next/server";

import { pickParams, proxyRead } from "@/lib/route-handler";

export const dynamic = "force-dynamic";

/** `?scope=system|tenant&tenant_id=` — read by the roles panel. */
export async function GET(request: NextRequest) {
  return proxyRead("/api/v1/operators/roles", pickParams(request.nextUrl, ["scope", "tenant_id"]));
}
