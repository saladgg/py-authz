import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const jar = new Map<string, string>();

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) => (jar.has(name) ? { value: jar.get(name) } : undefined),
    set: (name: string, value: string) => void jar.set(name, value),
    delete: (name: string) => void jar.delete(name),
  }),
}));

const { encrypt } = await import("./crypto");
const {
  forgetRefresh,
  getValidSession,
  getValidSessionForAction,
  readSession,
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_SECONDS,
} = await import("./session");

function seal(session: Record<string, unknown>) {
  jar.set(SESSION_COOKIE_NAME, encrypt(JSON.stringify(session)));
}

describe("session absolute lifetime (SEC3-12)", () => {
  beforeEach(() => jar.clear());

  const base = { accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 60_000 };

  it("accepts a session within its lifetime", async () => {
    seal({ ...base, issuedAt: Date.now() - 60_000 });
    expect(await readSession()).not.toBeNull();
  });

  it("rejects a session past its absolute lifetime, even if the cookie survived", async () => {
    seal({ ...base, issuedAt: Date.now() - (SESSION_MAX_AGE_SECONDS + 60) * 1000 });
    expect(await readSession()).toBeNull();
  });

  it("treats a pre-issuedAt session as expired rather than unlimited", async () => {
    seal(base);
    expect(await readSession()).toBeNull();
  });
});

describe("refreshing an expired token", () => {
  let refreshes: number;
  let status: number;

  beforeEach(() => {
    jar.clear();
    refreshes = 0;
    status = 200;
    vi.stubGlobal("fetch", async (url: string) => {
      if (url.endsWith("openid-configuration")) {
        return Response.json({ token_endpoint: "https://idp.example.com/token" });
      }
      refreshes += 1;
      await new Promise((resolve) => setTimeout(resolve, 5));
      return Response.json(
        { access_token: `new-${refreshes}`, refresh_token: "rotated", expires_in: 300 },
        { status },
      );
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  const expired = (refreshToken: string) =>
    seal({ accessToken: "old", refreshToken, expiresAt: Date.now() - 1, issuedAt: Date.now() - 1000 });

  it("asks the provider once for a page's calls and the requests after it", async () => {
    expired("rt-1");
    const sessions = await Promise.all([getValidSession(), getValidSession(), getValidSession()]);
    expect(sessions.map((s) => s?.accessToken)).toEqual(["new-1", "new-1", "new-1"]);
    expect((await getValidSession())?.accessToken).toBe("new-1");
    expect(refreshes).toBe(1);
  });

  it("doesn't share between sessions, nor after sign-out", async () => {
    expired("rt-2");
    await getValidSession();
    expired("rt-3");
    expect((await getValidSession())?.accessToken).toBe("new-2");
    forgetRefresh("rt-3");
    expect((await getValidSession())?.accessToken).toBe("new-3");
  });

  it("saves the new tokens where cookies can be written", async () => {
    expired("rt-4");
    await getValidSession();
    expect((await readSession())?.accessToken).toBe("old");
    await getValidSessionForAction();
    expect(await readSession()).toMatchObject({ accessToken: "new-1", refreshToken: "rotated" });
  });

  it("tries again after a failed refresh", async () => {
    expired("rt-5");
    status = 503;
    expect(await getValidSession()).toBeNull();
    status = 200;
    expect((await getValidSession())?.accessToken).toBe("new-2");
  });
});
