import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { cachedNames, forgetNames } from "./name-cache";

describe("cachedNames", () => {
  const load = vi.fn(async () => ({ names: new Map([["user:1", "a@example.com"]]), complete: true }));

  beforeEach(() => {
    vi.useFakeTimers();
    forgetNames();
    load.mockClear();
  });
  afterEach(() => void vi.useRealTimers());

  it("loads once a minute, also for simultaneous calls", async () => {
    const [a, b] = await Promise.all([cachedNames("t", "operators", load), cachedNames("t", "operators", load)]);
    expect(a).toBe(b);
    expect(load).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(60_000);
    await cachedNames("t", "operators", load);
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("never shares between people or lists", async () => {
    await cachedNames("t1", "operators", load);
    await cachedNames("t2", "operators", load);
    await cachedNames("t1", "service-accounts", load);
    expect(load).toHaveBeenCalledTimes(3);
  });

  it("keeps neither partial results nor failures", async () => {
    load.mockResolvedValueOnce({ names: new Map(), complete: false });
    expect((await cachedNames("t", "operators", load)).size).toBe(0);
    load.mockRejectedValueOnce(new Error("redirect"));
    await expect(cachedNames("t", "operators", load)).rejects.toThrow("redirect");
    expect((await cachedNames("t", "operators", load)).size).toBe(1);
  });

  it("starts over after a change", async () => {
    await cachedNames("t", "operators", load);
    forgetNames();
    await cachedNames("t", "operators", load);
    expect(load).toHaveBeenCalledTimes(2);
  });
});
