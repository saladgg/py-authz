import { afterEach, describe, expect, it, vi } from "vitest";

import { listTuples, readJson } from "./client-fetch";

function stubFetch(impl: (url: string) => Promise<Response>) {
  const spy = vi.fn(impl);
  vi.stubGlobal("fetch", spy);
  return spy;
}

describe("readJson", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("returns data and drops empty params", async () => {
    const spy = stubFetch(async () => Response.json({ tuples: [] }));
    const result = await listTuples("acme corp", { user: "user:1", relation: "" });
    expect(result).toEqual({ success: true, data: { tuples: [] } });
    expect(spy.mock.calls[0][0]).toBe("/api/tenants/acme%20corp/tuples?user=user%3A1");
  });

  it("surfaces the handler's detail", async () => {
    stubFetch(async () => Response.json({ detail: "Forbidden" }, { status: 403 }));
    expect(await readJson("/api/roles")).toEqual({ success: false, error: "Forbidden", status: 403 });
  });

  it("copes with non-JSON bodies and network failures", async () => {
    stubFetch(async () => new Response("<html>bad gateway</html>", { status: 502 }));
    expect(await readJson("/x")).toEqual({ success: false, error: "Request failed (502).", status: 502 });
    stubFetch(async () => {
      throw new TypeError("fetch failed");
    });
    expect((await readJson("/x")).success).toBe(false);
  });

  it("sends the browser to login on 401", async () => {
    const assign = vi.fn();
    vi.stubGlobal("window", { location: { assign } });
    stubFetch(async () => Response.json({ detail: "expired" }, { status: 401 }));
    await readJson("/x");
    expect(assign).toHaveBeenCalledWith("/login?error=session_expired");
  });
});
