import { describe, expect, it } from "vitest";

import { metricLabel, share } from "./metrics";

describe("metricLabel", () => {
  it("names the metrics it knows and passes others through", () => {
    expect(metricLabel("authz_denied_total")).toBe("Checks denied");
    expect(metricLabel("something_new_total")).toBe("something_new_total");
  });
});

describe("share", () => {
  it.each([
    [0, 0, null],
    [0, 10, "0%"],
    [1, 3, "33%"],
    [10, 10, "100%"],
    // Rounding must not hide a few denials, or claim there were only denials.
    [1, 1000, "<1%"],
    [999, 1000, ">99%"],
  ])("%d of %d is %s", (part, whole, expected) => expect(share(part, whole)).toBe(expected));
});
