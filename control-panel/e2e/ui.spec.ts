import { execFileSync } from "node:child_process";
import path from "node:path";

import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";

import { signIn } from "./helpers";

/** How the panel looks and behaves with real data on every screen. Runs
 * last (files go in name order): `onboarding.spec.ts` needs an empty start. */

const SCREENS: [path: string, title: string][] = [
  ["/dashboard", "Dashboard"],
  ["/tenants", "Tenants"],
  ["/tenants/northwind-health", "northwind-health"],
  ["/onboarding", "Onboarding"],
  ["/explorer", "Relationship Explorer"],
  ["/models", "Authorization Models"],
  ["/migrations", "Migrations"],
  ["/operators", "Operators & Roles"],
  ["/service-accounts", "Service Accounts"],
  ["/audit", "Audit Log"],
  ["/cache", "Cache & Performance"],
];

test.beforeAll(() => {
  test.setTimeout(120_000);
  const { PYTHON, API_URL, KEYCLOAK_URL, KEYCLOAK_REALM } = process.env;
  const script = path.resolve(__dirname, "../../scripts/seed_demo.py");
  const issuer = `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`;
  execFileSync(PYTHON!, [script, "--api-url", API_URL!, "--issuer", issuer], { stdio: "inherit" });
});

async function open(page: Page, screen: string) {
  await page.goto(screen);
  await expect(page.locator("main h1")).toBeVisible();
  await expect(page.locator("[aria-busy=true]")).toHaveCount(0);
}

const overflow = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

for (const colorScheme of ["light", "dark"] as const) {
  test(`every screen passes the accessibility checks in ${colorScheme} mode`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
    await signIn(page, "alice");
    for (const [screen, title] of SCREENS) {
      await open(page, screen);
      await expect(page).toHaveTitle(`${title} · py-authz control panel`);
      const { violations } = await new AxeBuilder({ page }).analyze();
      const found = violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(", ")}`);
      expect.soft(found, `${screen} in ${colorScheme} mode`).toEqual([]);
    }
  });
}

test.describe("on a phone", () => {
  test.use({ viewport: { width: 360, height: 740 }, hasTouch: true, isMobile: true });

  test("nothing is cut off, and buttons are big enough to touch", async ({ page }) => {
    test.setTimeout(120_000);
    await signIn(page, "alice");
    for (const [screen] of SCREENS) {
      await open(page, screen);
      expect.soft(await overflow(page), screen).toBeLessThanOrEqual(0);
      const outside = await page.evaluate(() =>
        [...document.querySelectorAll("main a, main button")]
          .filter((e) => e.checkVisibility() && e.getBoundingClientRect().right > window.innerWidth)
          .map((e) => e.textContent),
      );
      expect.soft(outside, `${screen}: past the right edge`).toEqual([]);
      const small = await page.evaluate(() =>
        [...document.querySelectorAll("main [data-slot=button]")]
          .filter((e) => e.checkVisibility() && e.getBoundingClientRect().height < 40)
          .map((e) => e.textContent),
      );
      expect.soft(small, `${screen}: too small`).toEqual([]);
    }
  });

  test("a table row shows every column, and is still a row", async ({ page }) => {
    await signIn(page, "alice");
    await open(page, "/service-accounts");
    const row = page.getByRole("row", { name: /ci-deployer/ });
    await row.scrollIntoViewIfNeeded();
    await expect(row.getByText("Created by")).toBeInViewport();
    await expect(row.getByRole("cell", { name: "alice@example.com" })).toBeInViewport();
  });

  test("the menu opens, navigates and closes", async ({ page }) => {
    await signIn(page, "alice");
    await page.getByRole("button", { name: "Open navigation" }).click();
    await page.getByRole("dialog").getByRole("link", { name: "Audit Log" }).click();
    await page.waitForURL("**/audit");
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });
});

test("the theme follows the device until someone chooses one", async ({ page }) => {
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await page.emulateMedia({ colorScheme: "light" });
  await signIn(page, "alice");
  const light = await background();
  await page.emulateMedia({ colorScheme: "dark" });
  await expect.poll(background).not.toBe(light);

  await page.getByRole("button", { name: "alice@example.com" }).click();
  await page.getByRole("menuitemradio", { name: "Light" }).click();
  await expect.poll(background).toBe(light);
  await page.reload();
  expect(await background()).toBe(light);
});

test("the keyboard can skip the navigation", async ({ page }) => {
  await signIn(page, "alice");
  await open(page, "/tenants");
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("main")).toBeFocused();
});

test("audit filters apply with Enter and can be cleared", async ({ page }) => {
  await signIn(page, "alice");
  await open(page, "/audit");
  await page.getByLabel("Decision").click();
  await page.getByRole("option", { name: "Denied only" }).click();
  await page.getByLabel("Resource").fill("system:default");
  await page.getByLabel("Resource").press("Enter");
  await page.waitForURL("**/audit?resource=system%3Adefault&allowed=false");
  await expect(page.getByRole("row", { name: /bob@example\.com .* Denied/ }).first()).toBeVisible();
  await expect(page.getByRole("cell", { name: "Allowed" })).toHaveCount(0);

  await page.getByRole("button", { name: "Clear filters" }).click();
  await page.waitForURL("**/audit");
  await expect(page.getByLabel("Resource")).toHaveValue("");
  await expect(page.getByLabel("Decision")).toContainText("Allowed or denied");
});

test("a migration names its tenants and waits for a yes", async ({ page }) => {
  await signIn(page, "alice");
  await open(page, "/migrations");
  await page.getByText(/^All tenants/).click();
  await expect(page.getByRole("button", { name: "Apply" })).toBeDisabled();
  await page.getByText("sandbox", { exact: true }).click();
  await page.getByRole("button", { name: "Apply" }).click();
  const dialog = page.getByRole("dialog", { name: "Migrate 1 tenant?" });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText(/^Job job_/)).toHaveCount(0);

  await page.getByRole("button", { name: "Apply" }).click();
  await dialog.getByRole("button", { name: "Migrate 1 tenant" }).click();
  await expect(page.getByText("1 succeeded:")).toBeVisible();
});

/** Run SQL on this run's own database. */
function sql(statement: string) {
  const script = `
import asyncio, asyncpg, os, sys
async def main():
    db = await asyncpg.connect(os.environ["POSTGRES_DSN"])
    await db.execute(sys.argv[1])
    await db.close()
asyncio.run(main())`;
  execFileSync(process.env.PYTHON!, ["-c", script, statement], { stdio: "inherit" });
}

test("a second migration of the same tenant is refused, and says why", async ({ page }) => {
  sql(`INSERT INTO control_plane_jobs (id, kind, status, params_json)
       VALUES ('job_busy', 'migrate', 'running', '{"tenant_ids": ["sandbox"]}')`);
  try {
    await signIn(page, "alice");
    await open(page, "/migrations");
    await page.getByRole("button", { name: "Apply" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /^Migrate/ }).click();
    const refusal = page.getByText(/Migration job_busy is still running/);
    await expect(refusal).toBeVisible();
    await page.screenshot({ path: "test-results/migration-refused-1280.png" });
    await page.setViewportSize({ width: 360, height: 800 });
    await expect(refusal).toBeVisible();
    expect(await overflow(page)).toBeLessThanOrEqual(0);
    await page.screenshot({ path: "test-results/migration-refused-360.png" });
    await page.emulateMedia({ colorScheme: "dark" });
    await page.screenshot({ path: "test-results/migration-refused-360-dark.png" });
  } finally {
    sql("DELETE FROM control_plane_jobs WHERE id = 'job_busy'");
  }
});

test("a relationship is granted, found, and revoked after a yes", async ({ page }) => {
  await signIn(page, "alice");
  await open(page, "/explorer?tenant_id=northwind-health");
  const grant = page.locator("[data-slot=card]", { hasText: "Grant or revoke by hand" });
  await grant.getByLabel("User").fill("user:visitor");
  await grant.getByLabel("Relation").fill("viewer");
  await grant.getByLabel("Object type").fill("document");
  await grant.getByLabel("Object ID").fill("ward-rota");
  await expect(grant.getByRole("button", { name: "Grant" })).toBeDisabled();
  await grant.getByLabel("Reason").fill("Ward visit");
  await grant.getByRole("button", { name: "Grant" }).click();
  await expect(page.getByText("Granted.")).toBeVisible();

  const search = page.getByRole("search");
  await search.getByLabel("User").fill("user:visitor");
  await search.getByLabel("Object").fill("document:ward-rota");
  await search.getByLabel("Object").press("Enter");
  // Not by role: an open dialog hides the page behind it from screen readers.
  const row = page.locator("tbody tr", { hasText: "document:ward-rota" });
  await expect(row).toBeVisible();

  await grant.getByLabel("Reason").fill("Visit over");
  await grant.getByRole("button", { name: "Revoke" }).click();
  await expect(row).toBeVisible();
  await page.getByRole("dialog").getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByText("No relationship matches that search.")).toBeVisible();
});

test("rotating a secret warns first, then shows the new one once", async ({ page }) => {
  await signIn(page, "alice");
  await open(page, "/service-accounts");
  const row = page.getByRole("row", { name: /support-console/ });
  await row.getByRole("button", { name: "Rotate secret" }).click();
  await expect(page.getByText(/current one stops working immediately/)).toBeVisible();
  await page.getByRole("dialog").getByRole("button", { name: "Rotate secret" }).click();
  await expect(page.getByText(/you will not see it again/)).toBeVisible();
  await expect(page.getByText(/^pasa_sa_/)).toBeVisible();

  // Nothing can be done with a revoked account, so nothing is offered.
  const revoked = page.getByRole("row", { name: /legacy-importer/, includeHidden: true });
  await expect(revoked.getByRole("button", { includeHidden: true })).toHaveCount(0);
});

test("role holders are shown by name, and granted by exact ID", async ({ page }) => {
  await signIn(page, "alice");
  await open(page, "/operators");
  await expect(page.getByRole("row", { name: /grace@example\.com admin/ })).toBeVisible();
  await expect(page.getByRole("row", { name: /ci-deployer auditor/ })).toBeVisible();

  const option = page.locator("datalist option", { hasText: "bob@example.com" });
  const subject = (await option.getAttribute("value"))!;
  await page.getByLabel("Subject (OIDC sub)").fill(subject);
  await expect(page.locator("form").getByText("bob@example.com", { exact: true }).first()).toBeVisible();
});

test("someone with no role is told what they need", async ({ page }) => {
  await signIn(page, "bob");
  await expect(page.getByRole("link", { name: "Service Accounts" })).toHaveCount(0);
  for (const screen of ["/dashboard", "/tenants", "/explorer", "/service-accounts"]) {
    await open(page, screen);
    await expect(page.getByText(/You need system#auditor/).first()).toBeVisible();
  }
});

test("an API that hangs ends in an error, and the panel recovers", async ({ page }) => {
  test.setTimeout(120_000); // it waits out the panel's own 10 s limit, twice
  await signIn(page, "alice");
  await open(page, "/dashboard");

  const check = async (name: string, error: Locator) => {
    await expect(error).toBeVisible({ timeout: 25_000 });
    for (const [width, colorScheme] of [[1280, "light"], [360, "light"], [360, "dark"]] as const) {
      await page.setViewportSize({ width, height: 800 });
      await page.emulateMedia({ colorScheme });
      await expect(error).toBeVisible();
      expect(await overflow(page)).toBeLessThanOrEqual(0);
      await page.screenshot({ path: `test-results/${name}-${width}-${colorScheme}.png` });
    }
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.emulateMedia({ colorScheme: "light" });
  };

  const api = Number(process.env.API_PID);
  process.kill(api, "SIGSTOP");
  try {
    // Moving between screens keeps the navigation and explains inline.
    await page.getByRole("link", { name: "Tenants", exact: true }).first().click();
    await page.waitForURL("**/tenants");
    await check("api-hangs-inline", page.locator("main").getByText(/took too long to answer/).first());
    await page.reload();
    await check("api-hangs-full", page.getByText("Something went wrong loading this screen"));
  } finally {
    process.kill(api, "SIGCONT");
  }
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { name: "Tenants", level: 1 })).toBeVisible();
});

test("a tenant that can't be opened offers no actions", async ({ page }) => {
  await signIn(page, "alice");
  await open(page, "/tenants/no-such-tenant");
  await expect(page.getByText("Couldn't load tenant")).toBeVisible();
  await expect(page.locator("main").getByRole("button")).toHaveCount(0);
});
