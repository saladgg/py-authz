import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { openKeycloak, submitCode, submitCredentials, totp } from "./helpers";

/** Keycloak's sign-in pages, as styled by `docker/keycloak/themes/py-authz`. */

const background = (page: Page) =>
  page.evaluate(() => getComputedStyle(document.body).backgroundColor);

async function expectNoSidewaysScroll(page: Page) {
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth),
  ).toBeLessThanOrEqual(0);
}

async function expectAccessible(page: Page) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(", ")}`)).toEqual([]);
}

/** The key an authenticator app is given when it can't scan the code. */
function fromBase32(key: string) {
  const bits = [...key.replace(/\s/g, "")]
    .map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  return Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
}

test("the sign-in page has the panel's look", async ({ page }) => {
  const failed: string[] = [];
  page.on("response", (r) => r.status() >= 400 && failed.push(`${r.status()} ${r.url()}`));
  await openKeycloak(page);

  await expect(
    page.locator('link[href$="/css/py-authz.css"]'),
    "Keycloak doesn't have the theme: recreate its container (docs/control_plane.md, section 9)",
  ).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await expect(page.getByLabel("Username or email")).toBeFocused();
  await page.evaluate(() => document.fonts.ready);
  expect(
    await page.evaluate(() =>
      [...document.fonts].some((f) => f.family.includes("Geist") && f.status === "loaded"),
    ),
  ).toBe(true);
  expect(failed).toEqual([]);

  const field = await page.locator("#username").locator("..").boundingBox();
  const button = await page.locator("#kc-login").boundingBox();
  expect(button).toMatchObject({ x: field!.x, width: field!.width });
});

test("a wrong password is explained, and the password can be shown", async ({ page }) => {
  await openKeycloak(page);
  await submitCredentials(page, "alice", "wrong");
  await expect(page.getByText("Invalid username or password.")).toBeVisible();
  await expect(page.locator("#username")).toHaveValue("alice");

  await page.locator("#password").fill("secret");
  await page.getByRole("button", { name: "Show password" }).click();
  await expect(page.locator("#password")).toHaveAttribute("type", "text");
});

test("a password alone isn't enough: a code is needed too", async ({ page }) => {
  await openKeycloak(page);
  await submitCredentials(page, "alice");
  const code = page.getByLabel("Code from your authenticator app");
  await expect(code).toBeFocused();
  await expect(code).toHaveAttribute("autocomplete", "one-time-code");
  await expect(code).toHaveAttribute("inputmode", "numeric");
  const card = (await page.locator(".pf-v5-c-login__main").boundingBox())!;
  const button = (await page.locator("#kc-login").boundingBox())!;
  const below = card.y + card.height - (button.y + button.height);
  expect(below, "space under the button").toBeLessThan(45);
  await page.screenshot({ path: test.info().outputPath("code.png") });
  await expectAccessible(page);
  await page.setViewportSize({ width: 320, height: 640 });
  await expectNoSidewaysScroll(page);

  // Going straight to the panel doesn't get past it.
  const elsewhere = await page.context().newPage();
  await elsewhere.goto(`${process.env.PANEL_URL}/dashboard`);
  await expect(elsewhere).toHaveURL(/\/login/);
  await elsewhere.close();

  await submitCode(page, totp("some other secret"));
  await expect(page.getByText(/That code isn't right/)).toBeVisible();
  await submitCode(page);
  await page.waitForURL("**/dashboard");
});

test("a new user sets up an authenticator and a password", async ({ page }) => {
  await openKeycloak(page);
  await submitCredentials(page, "newcomer");
  await expect(page.getByRole("heading", { name: "Set up two-factor sign-in" })).toBeVisible();
  await expect(page.getByRole("img", { name: "Scan this with the app:" })).toBeVisible();
  await expectAccessible(page);
  await page.screenshot({ path: test.info().outputPath("setup-1280.png"), fullPage: true });
  await page.setViewportSize({ width: 360, height: 740 });
  await page.screenshot({ path: test.info().outputPath("setup-360.png"), fullPage: true });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.reload();
  await expectAccessible(page);
  await page.screenshot({ path: test.info().outputPath("setup-360-dark.png"), fullPage: true });
  await page.setViewportSize({ width: 320, height: 640 });
  await expectNoSidewaysScroll(page);

  await page.getByRole("link", { name: "Can't scan it?" }).click();
  const key = page.locator("#kc-totp-secret-key");
  await expect(key).toBeVisible();
  await expectNoSidewaysScroll(page);
  const secret = fromBase32(await key.innerText());

  await page.locator("#totp").fill("000000");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText(/That code isn't right/)).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("setup-error.png"), fullPage: true });
  await page.locator("#totp").fill(totp(secret));
  await page.locator("#userLabel").fill("Phone");
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page.getByRole("heading", { name: "Choose a password" })).toBeVisible();
  await page.locator("#password-new").fill("a-long-passphrase");
  await page.locator("#password-confirm").fill("something else");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("Passwords don't match.")).toBeVisible();

  await page.locator("#password-new").fill("a-long-passphrase");
  await page.locator("#password-confirm").fill("a-long-passphrase");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForURL(`${process.env.PANEL_URL}/**`);

  // From then on it's their own authenticator that counts.
  await page.context().clearCookies();
  await openKeycloak(page);
  await submitCredentials(page, "newcomer", "a-long-passphrase");
  await submitCode(page);
  await expect(page.getByText(/That code isn't right/)).toBeVisible();
  await submitCode(page, totp(secret));
  await page.waitForURL("**/dashboard");
});

test("it follows the browser's dark mode", async ({ page }) => {
  await openKeycloak(page);
  const light = await background(page);
  await page.emulateMedia({ colorScheme: "dark" });
  await page.reload();
  await expect.poll(() => background(page)).not.toBe(light);
});

test("it fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await openKeycloak(page);
  await expectNoSidewaysScroll(page);
  await submitCredentials(page, "alice", "wrong");
  await expect(page.getByText("Invalid username or password.")).toBeVisible();
  await expectNoSidewaysScroll(page);
  await page.screenshot({ path: test.info().outputPath("error-320.png") });
});
