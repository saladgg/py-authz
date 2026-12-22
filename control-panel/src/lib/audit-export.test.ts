import { afterEach, describe, expect, it, vi } from "vitest";

import { EXPORT_ROW_LIMIT, readAuditExport } from "./audit-export";
import type { Session } from "./session";

const session = { accessToken: "t" } as Session;

/** Serves `total` rows the way the API does, rejecting `limit` over 500. */
function stubApi(total: number) {
  const urls: URL[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string) => {
      const url = new URL(input);
      urls.push(url);
      const limit = Number(url.searchParams.get("limit"));
      if (limit > 500) return Response.json({ detail: "too large" }, { status: 422 });
      const start = Number(url.searchParams.get("cursor") ?? 0);
      const items = Array.from({ length: Math.min(limit, total - start) }, (_, i) => ({ id: start + i }));
      const next = start + limit < total ? String(start + limit) : null;
      return Response.json({ items, next_cursor: next });
    }),
  );
  return urls;
}

describe("readAuditExport", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("follows cursors and keeps the filters on every page", async () => {
    const urls = stubApi(1200);
    const rows = await readAuditExport(session, { action: "grant" });
    expect(rows).toHaveLength(1200);
    expect(urls.map((u) => u.searchParams.get("action"))).toEqual(["grant", "grant", "grant"]);
  });

  it("stops at the export limit", async () => {
    const urls = stubApi(100_000);
    expect(await readAuditExport(session, {})).toHaveLength(EXPORT_ROW_LIMIT);
    expect(urls).toHaveLength(4);
  });
});
