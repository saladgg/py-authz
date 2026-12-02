import { describe, expect, it, vi } from "vitest";

const redirect = vi.fn((url: string) => {
  throw new Error(`NEXT_REDIRECT:${url}`);
});
vi.mock("next/navigation", () => ({
  redirect: (url: string) => redirect(url),
  unstable_rethrow: (error: unknown) => {
    if (error instanceof Error && error.message.startsWith("NEXT_")) throw error;
  },
}));

const { ApiError } = await import("./api");
const { load } = await import("./load");

describe("load (DX3-14)", () => {
  it("keeps the data", async () => {
    expect(await load(Promise.resolve({ items: [1] }))).toEqual({ ok: true, data: { items: [1] } });
  });

  it("reports failures instead of empty data", async () => {
    expect(await load(Promise.reject(new ApiError(403, null, "Forbidden")))).toEqual({
      ok: false,
      status: 403,
      error: "Forbidden",
    });
    vi.spyOn(console, "error").mockImplementation(() => {});
    const failed = await load(Promise.reject(new Error("ECONNREFUSED 10.0.0.5")));
    expect(failed).toMatchObject({ ok: false, status: 502 });
    expect(JSON.stringify(failed)).not.toContain("10.0.0.5");
  });

  it("lets Next's internal errors through", async () => {
    await expect(load(Promise.reject(new Error("NEXT_REDIRECT:/login")))).rejects.toThrow("NEXT_REDIRECT");
  });

  it("sends a rejected session to sign-in", async () => {
    await expect(load(Promise.reject(new ApiError(401, null)))).rejects.toThrow(
      "NEXT_REDIRECT:/login?error=session_expired",
    );
  });
});
