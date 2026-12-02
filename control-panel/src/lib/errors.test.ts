import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "./api";
import { GENERIC_ERROR, publicErrorMessage, publicErrorStatus, UNREACHABLE_ERROR } from "./errors";

describe("publicErrorMessage (ARCH3-18)", () => {
  afterEach(() => vi.restoreAllMocks());

  it("passes a 4xx API detail through", () => {
    expect(publicErrorMessage(new ApiError(404, null, "Tenant not found"))).toBe("Tenant not found");
    expect(publicErrorStatus(new ApiError(404, null))).toBe(404);
  });

  it("hides network errors and 5xx bodies", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const leaky = new Error("connect ECONNREFUSED 10.0.0.5:8000");
    expect(publicErrorMessage(leaky)).toBe(GENERIC_ERROR);
    expect(publicErrorStatus(leaky)).toBe(502);
    expect(publicErrorMessage(new ApiError(500, null, "Traceback ..."))).toBe(GENERIC_ERROR);
    expect(publicErrorMessage(new ApiError(502, null))).toBe(UNREACHABLE_ERROR);
  });
});
