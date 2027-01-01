import { createHmac } from "node:crypto";

import { expect, type APIRequestContext, type Page } from "@playwright/test";

/** Go from the panel's sign-in screen to Keycloak's. */
export async function openKeycloak(page: Page) {
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in" }).or(page.getByRole("link", { name: "Sign in" })).click();
  await page.waitForURL(`${process.env.KEYCLOAK_URL}/**`);
}

export async function submitCredentials(page: Page, user: string, password = user) {
  await page.locator("#username").fill(user);
  await page.locator("#password").fill(password);
  await page.locator("#kc-login").click();
}

/** The code an authenticator app would show now (RFC 6238). */
export function totp(secret: Buffer | string = process.env.DEV_TOTP_SECRET!) {
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const digest = createHmac("sha1", secret).update(step).digest();
  const number = digest.readUInt32BE(digest.at(-1)! & 0xf) & 0x7fffffff;
  return String(number % 1_000_000).padStart(6, "0");
}

export async function submitCode(page: Page, code = totp()) {
  await page.locator("#otp").fill(code);
  await page.locator("#kc-login").click();
}

/** Sign in through Keycloak's own login page, with the development accounts'
 * shared authenticator (`scripts/totp.py`). */
export async function signIn(page: Page, user: string) {
  await openKeycloak(page);
  await submitCredentials(page, user);
  await submitCode(page);
  await page.waitForURL("**/dashboard");
}

/** Read-only view of the throwaway realm, to check what was really created. */
export class Keycloak {
  private constructor(
    private request: APIRequestContext,
    private token: string,
  ) {}

  static async connect(request: APIRequestContext) {
    const res = await request.post(
      `${process.env.KEYCLOAK_URL}/realms/master/protocol/openid-connect/token`,
      {
        form: {
          grant_type: "password",
          client_id: "admin-cli",
          username: process.env.KEYCLOAK_ADMIN ?? "admin",
          password: process.env.KEYCLOAK_ADMIN_PASSWORD ?? "admin",
        },
      },
    );
    expect(res.ok()).toBe(true);
    return new Keycloak(request, (await res.json()).access_token);
  }

  async get<T>(path: string): Promise<T> {
    const res = await this.request.get(
      `${process.env.KEYCLOAK_URL}/admin/realms/${process.env.KEYCLOAK_REALM}${path}`,
      { headers: { Authorization: `Bearer ${this.token}` } },
    );
    expect(res.ok(), `GET ${path}: ${res.status()}`).toBe(true);
    return res.json();
  }

  async user(username: string) {
    type User = { id: string; email?: string; requiredActions: string[] };
    return (await this.get<User[]>(`/users?exact=true&username=${username}`)).at(0);
  }
}
