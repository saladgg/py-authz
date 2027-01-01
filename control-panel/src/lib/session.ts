/**
 * The BFF session cookie: an encrypted blob (see `crypto.ts`) holding
 * the OIDC access/refresh tokens. The browser only ever holds this one
 * httpOnly cookie — never the raw tokens.
 */
import "server-only";
import { cookies } from "next/headers";

import { decrypt, encrypt } from "./crypto";
import { env } from "./env";
import { refreshTokens, type TokenSet } from "./oidc";

export const SESSION_COOKIE_NAME = "cp_session";
export const PKCE_COOKIE_NAME = "cp_pkce";
export const STATE_COOKIE_NAME = "cp_state";

/** Short-lived — only alive between `/api/auth/login` and
 * `/api/auth/callback`, never meant to outlive that round trip. */
export const LOGIN_FLOW_COOKIE_MAX_AGE_SECONDS = 5 * 60;

export interface Session {
  accessToken: string;
  refreshToken: string | null;
  /** Access-token expiry, epoch milliseconds. */
  expiresAt: number;
  /** When the user signed in, epoch milliseconds. Sealed inside the
   * encrypted cookie so the absolute session lifetime is enforced
   * server-side (SEC3-12) — not only by the cookie's `maxAge`, which a
   * client holding a stolen cookie value simply ignores. */
  issuedAt: number;
}

/** Absolute session lifetime, regardless of how long the IdP keeps
 * refreshing tokens. */
export const SESSION_MAX_AGE_SECONDS = 60 * 60 * 8;

/** So a request that's mid-flight right as the token expires gets a clean
 * refresh instead of a 401 from the backend. */
const EXPIRY_LEEWAY_MS = 10_000;

function isPastAbsoluteLifetime(session: Session): boolean {
  return Date.now() - session.issuedAt > SESSION_MAX_AGE_SECONDS * 1000;
}

function isExpired(session: Session): boolean {
  return Date.now() >= session.expiresAt - EXPIRY_LEEWAY_MS;
}

/**
 * Read the session as stored, with NO refresh attempt — safe to call
 * from a Server Component (read-only). May return an *expired* session;
 * most callers want `getValidSession()` instead.
 */
export async function readSession(): Promise<Session | null> {
  const store = await cookies();
  const raw = store.get(SESSION_COOKIE_NAME)?.value;
  if (!raw) return null;

  const decrypted = decrypt(raw);
  if (!decrypted) return null;

  try {
    const parsed = JSON.parse(decrypted) as Partial<Session>;
    if (
      typeof parsed.accessToken !== "string" ||
      typeof parsed.expiresAt !== "number" ||
      // Sessions sealed before `issuedAt` existed are treated as expired
      // (one forced re-login), never as "no lifetime limit".
      typeof parsed.issuedAt !== "number"
    ) {
      return null;
    }
    const session: Session = {
      accessToken: parsed.accessToken,
      refreshToken: parsed.refreshToken ?? null,
      expiresAt: parsed.expiresAt,
      issuedAt: parsed.issuedAt,
    };
    return isPastAbsoluteLifetime(session) ? null : session;
  } catch {
    return null;
  }
}

/**
 * Return a session with a *usable* access token, transparently
 * refreshing via the OIDC refresh grant if the stored one has expired.
 *
 * Next.js only allows writing cookies from a Route Handler or Server
 * Action, never from a Server Component render, so a page can't save the
 * refreshed token. It uses it anyway, and `refreshOnce()` keeps it for the
 * page's other calls and the requests that follow. Code that can write
 * cookies should call `getValidSessionForAction()` instead.
 */
export async function getValidSession(): Promise<Session | null> {
  const session = await readSession();
  if (!session) return null;
  if (!isExpired(session)) return session;
  if (!session.refreshToken) return null;

  try {
    const refreshed = await refreshOnce(session.refreshToken);
    return {
      accessToken: refreshed.accessToken,
      refreshToken: refreshed.refreshToken ?? session.refreshToken,
      expiresAt: refreshed.expiresAt,
      // A refresh never extends the absolute lifetime.
      issuedAt: session.issuedAt,
    };
  } catch {
    return null; // refresh token itself expired/revoked — session is over
  }
}

/** Shared through `globalThis` because Next bundles pages and Route
 * Handlers separately, each with its own copy of this module. */
const shared = globalThis as typeof globalThis & {
  __cpRefreshes?: Map<string, Promise<TokenSet>>;
};
const refreshes = (shared.__cpRefreshes ??= new Map<string, Promise<TokenSet>>());

/**
 * Refresh a token once, however many calls need it: a page makes several
 * at the same time, and each used to ask the provider. With refresh-token
 * rotation on, all but the first would even have failed. The result is
 * kept (in this process) until its access token expires.
 */
async function refreshOnce(refreshToken: string): Promise<TokenSet> {
  const known = refreshes.get(refreshToken);
  if (known) return known;

  const refreshing = refreshTokens({
    issuer: env.oidcIssuer(),
    clientId: env.oidcClientId(),
    refreshToken,
  });
  refreshes.set(refreshToken, refreshing);
  const forget = () => {
    if (refreshes.get(refreshToken) === refreshing) refreshes.delete(refreshToken);
  };
  try {
    const tokens = await refreshing;
    setTimeout(forget, Math.max(0, tokens.expiresAt - EXPIRY_LEEWAY_MS - Date.now())).unref();
    return tokens;
  } catch (error) {
    forget();
    throw error;
  }
}

/** At sign-out, so a copy of the old cookie can't pick up the tokens. */
export function forgetRefresh(refreshToken: string): void {
  refreshes.delete(refreshToken);
}

/**
 * Same as `getValidSession()`, but saves a refreshed token in the cookie.
 * For Server Actions and Route Handlers, which are allowed to.
 */
export async function getValidSessionForAction(): Promise<Session | null> {
  const before = await readSession();
  const valid = await getValidSession();
  if (valid && (!before || valid.accessToken !== before.accessToken)) {
    await writeSessionCookie(valid);
  }
  return valid;
}

/** Route Handler / Server Action only. */
export async function writeSessionCookie(session: Session): Promise<void> {
  const store = await cookies();
  store.set(SESSION_COOKIE_NAME, encrypt(JSON.stringify(session)), {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    // A Keycloak refresh token often outlives this by a lot — bound the
    // cookie itself to something finite regardless, so an abandoned
    // browser tab doesn't stay silently authenticated indefinitely. The
    // same limit is enforced server-side from the sealed `issuedAt`.
    maxAge: SESSION_MAX_AGE_SECONDS,
  });
}

/** Route Handler / Server Action only. */
export async function clearSessionCookie(): Promise<void> {
  const store = await cookies();
  store.delete(SESSION_COOKIE_NAME);
}
