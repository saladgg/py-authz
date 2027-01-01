import { expect, test, type Page } from "@playwright/test";

import { openKeycloak, submitCredentials } from "./helpers";

/** Keycloak's sign-in pages, as styled by `docker/keycloak/themes/py-authz`. */

const background = (page: Page) =>
  page.evaluate(() => getComputedStyle(document.body).backgroundColor);

async function expectNoSidewaysScroll(page: Page) {
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth),
  ).toBeLessThanOrEqual(0);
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

test("a new user chooses a password and gets to the panel", async ({ page }) => {
  await openKeycloak(page);
  await submitCredentials(page, "newcomer");
  await expect(page.getByRole("heading", { name: "Choose a password" })).toBeVisible();

  await page.locator("#password-new").fill("a-long-passphrase");
  await page.locator("#password-confirm").fill("something else");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("Passwords don't match.")).toBeVisible();

  await page.locator("#password-new").fill("a-long-passphrase");
  await page.locator("#password-confirm").fill("a-long-passphrase");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForURL(`${process.env.PANEL_URL}/**`);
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
});
