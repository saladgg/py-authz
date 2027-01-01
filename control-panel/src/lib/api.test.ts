import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, apiFetch, apiFetchText } from "./api";

const session = { accessToken: "t", refreshToken: null, expiresAt: Date.now() + 60_000, issuedAt: Date.now() };

describe("apiFetch (DX3-13)", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("wraps a non-JSON error body in ApiError without exposing it", async () => {
    vi.stubGlobal("fetch", async () => new Response("<html>502 Bad Gateway</html>", { status: 502 }));
    const error = await apiFetch("/x", { session }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(502);
    expect((error as ApiError).message).not.toContain("<html>");
  });

  it("treats a non-JSON 200 as a bad gateway", async () => {
    vi.stubGlobal("fetch", async () => new Response("ok", { status: 200 }));
    await expect(apiFetch("/x", { session })).rejects.toMatchObject({ status: 502 });
  });

  it("wraps network failures, keeping the cause for logs", async () => {
    const cause = new TypeError("fetch failed: ECONNREFUSED");
    vi.stubGlobal("fetch", async () => {
      throw cause;
    });
    const error = (await apiFetch("/x", { session }).catch((e: unknown) => e)) as ApiError;
    expect(error.status).toBe(502);
    expect(error.message).not.toContain("ECONNREFUSED");
    expect(error.cause).toBe(cause);
  });

  it("uses the API's detail on JSON errors", async () => {
    vi.stubGlobal("fetch", async () => Response.json({ detail: "Tenant not found" }, { status: 404 }));
    await expect(apiFetch("/x", { session })).rejects.toMatchObject({ status: 404, message: "Tenant not found" });
  });

  it("gives up on an API that hangs, before or during the answer", async () => {
    const timeout = new DOMException("The operation timed out", "TimeoutError");
    vi.stubGlobal("fetch", async () => {
      throw timeout;
    });
    await expect(apiFetch("/x", { session })).rejects.toMatchObject({ status: 504, cause: timeout });

    const stalled = () => new ReadableStream({ start: (controller) => controller.error(timeout) });
    vi.stubGlobal("fetch", async () => new Response(stalled()));
    await expect(apiFetch("/x", { session })).rejects.toMatchObject({ status: 504 });
    await expect(apiFetchText("/x", { session })).rejects.toMatchObject({ status: 504 });
  });

  it("waits longer for changes than for reads", async () => {
    const limits = vi.spyOn(AbortSignal, "timeout");
    vi.stubGlobal("fetch", async () => Response.json({}));
    await apiFetch("/x", { session });
    await apiFetch("/x", { session, method: "POST" });
    expect(limits.mock.calls).toEqual([[10_000], [60_000]]);
    limits.mockRestore();
  });
});
