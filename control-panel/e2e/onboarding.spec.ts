import { readFile } from "node:fs/promises";

import { expect, test, type Page } from "@playwright/test";

import { Keycloak, signIn } from "./helpers";

const tenantTemplate = ({ options = "", users = "", checks = "" } = {}) => `
version: 1
tenant: {id: acme-corp${options}}
users:
  - {username: jane.doe, email: jane@acme.example, first_name: Jane, last_name: Doe, groups: [Engineering]}
  - {username: alice, email: alice@example.com, roles: [Reader]}
${users}
groups:
  - {name: Engineering, roles: [Writer], openfga: {object: "team:eng", relation: member}}
roles:
  - {name: Writer, permissions: [{relation: editor, object: "document:plan"}]}
  - {name: Reader, permissions: [{relation: viewer, object: "document:plan"}]}
relationships:
  - {user: "team:eng#member", relation: editor, object: "document:wiki"}
  - user: user:alice
    relation: viewer
    object: document:rota
    condition: {name: office_hours, context: {start: 9}}
operators:
  - {subject: alice, role: admin}
checks:
  - {user: "user:jane.doe", relation: viewer, object: "document:wiki"}
  - {user: "user:alice", relation: editor, object: "document:plan", allowed: false}
  - {user: "user:alice", relation: viewer, object: "document:rota", context: {hour: 10}}
  - {user: "user:alice", relation: viewer, object: "document:rota", context: {hour: 8}, allowed: false}
${checks}
`;

async function upload(page: Page, text: string, name = "tenant.yaml") {
  await page.goto("/onboarding");
  await page
    .getByLabel("Upload a template")
    .setInputFiles({ name, mimeType: "text/plain", buffer: Buffer.from(text) });
}

async function apply(page: Page, reason: string) {
  await expect(page.getByRole("button", { name: "Apply" })).toBeDisabled();
  await page.getByLabel(/^Reason/).fill(reason);
  await page.getByRole("button", { name: "Apply" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Apply" }).click();
}

const result = (page: Page) => page.locator("[data-slot=card]", { hasText: "3. Result" });

test.describe.serial("tenant onboarding", () => {
  test.beforeEach(async ({ page }) => signIn(page, "alice"));

  for (const format of ["YAML", "JSON"]) {
    test(`the downloaded ${format} template previews cleanly as it is`, async ({ page }) => {
      await page.getByRole("link", { name: "Onboarding" }).click();
      const downloading = page.waitForEvent("download");
      await page.getByText(`Download ${format}`).click();
      const download = await downloading;
      expect(download.suggestedFilename()).toBe(`tenant-template.${format.toLowerCase()}`);
      const text = await readFile(await download.path(), "utf8");
      if (format === "YAML") expect(text).toContain("condition office_hours(hour, start)");

      await upload(page, text, download.suggestedFilename());
      await expect(page.getByText("Ready to create acme-corp")).toBeVisible();
    });
  }

  test("problems are listed with their line, and can't be applied", async ({ page }) => {
    await upload(
      page,
      [
        "version: 1",
        "tenant: {id: broken, colour: red}",
        "users:",
        "  - {username: sam, email: sam@acme.example, groups: [nope]}",
        "  - {username: SAM, email: sam@acme.example}",
        "relationships:",
        "  - {user: 'user:sam', relation: reader, object: 'document:1'}",
      ].join("\n"),
    );
    // All at once: one mistake doesn't hide the others.
    await expect(page.getByText("5 problems to fix")).toBeVisible();
    await expect(page.getByText("Unknown field 'colour'")).toBeVisible();
    await expect(page.getByText(/has no relation 'reader'/)).toBeVisible();
    await expect(
      page.getByRole("row", { name: /Error 5 users\[1\]\.username Duplicate username 'SAM'/ }),
    ).toBeVisible();
    await expect(page.getByRole("row", { name: /4 users\[0\]\.groups\[0\]/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Apply" })).toHaveCount(0);

    await expect(page.getByText("tenant.yaml", { exact: true })).toBeVisible();
    await page.getByLabel("Template", { exact: true }).fill("version: 1\ntenant: {id: fixed}");
    await expect(page.getByText("tenant.yaml (edited)")).toBeVisible();
    await expect(page.getByText("5 problems to fix")).toHaveCount(0); // stale preview dropped
    await page.getByRole("button", { name: "Preview" }).click();
    await expect(page.getByText("Ready to create fixed")).toBeVisible();
  });

  test("a file that isn't text is refused in the browser", async ({ page }) => {
    await page.goto("/onboarding");
    await page
      .getByLabel("Upload a template")
      .setInputFiles({ name: "x.yaml", mimeType: "", buffer: Buffer.from([0xff, 0xfe, 0x00]) });
    await expect(page.getByText(/isn't UTF-8 text/)).toBeVisible();
  });

  test("a file chosen while the page is still loading isn't lost", async ({ page }) => {
    let release = () => {};
    const released = new Promise<void>((resolve) => (release = resolve));
    await page.route("**/_next/static/**/*.js", async (route) => {
      await released;
      await route.continue();
    });
    await page.goto("/onboarding", { waitUntil: "commit" });
    await page
      .getByLabel("Upload a template")
      .setInputFiles({ name: "early.yaml", mimeType: "", buffer: Buffer.from(tenantTemplate()) });
    release();
    await expect(page.getByText("Ready to create acme-corp")).toBeVisible();
  });

  test("a failed access check undoes everything", async ({ page, request }) => {
    const check = '  - {user: "user:alice", relation: owner, object: "document:plan"}';
    await upload(page, tenantTemplate({ checks: check }));
    await apply(page, "Will fail");

    await expect(result(page).getByText("Nothing was kept")).toBeVisible();
    await expect(result(page).getByText(/checks\[4\] expected allowed, but it is denied/)).toBeVisible();
    await expect(result(page).getByText("Needs cleaning up by hand")).toHaveCount(0);

    const keycloak = await Keycloak.connect(request);
    expect(await keycloak.user("jane.doe")).toBeUndefined();
    expect(await keycloak.get("/groups?search=acme-corp")).toEqual([]);
    await page.goto("/tenants");
    await expect(page.getByText("No tenants yet")).toBeVisible();
  });

  test("a full template sets up Keycloak and OpenFGA", async ({ page, request }) => {
    await upload(page, tenantTemplate());
    await expect(page.getByText("Ready to create acme-corp")).toBeVisible();
    await page.getByText("OpenFGA relationships").click();
    await expect(page.getByText("team:eng#member editor document:wiki")).toBeVisible();
    await expect(page.getByText("Users 1 new, 1 already there")).toBeVisible();

    await apply(page, "New customer");
    await expect(result(page).getByText("4 access checks passed", { exact: false })).toBeVisible();
    await expect(result(page).getByText("Users: 1", { exact: true })).toBeVisible();
    await expect(result(page).getByText(/^1 new account has no password yet/)).toBeVisible();
    // People are shown by email, not by token subject.
    await expect(
      page.getByRole("row", { name: /acme-corp Succeeded New customer .* alice@example\.com/ }),
    ).toBeVisible();

    const keycloak = await Keycloak.connect(request);
    const jane = await keycloak.user("jane.doe");
    expect(jane?.requiredActions).toEqual(["UPDATE_PASSWORD"]);
    const groups = await keycloak.get<{ path: string }[]>(`/users/${jane?.id}/groups`);
    expect(groups.map((g) => g.path)).toEqual(["/acme-corp/Engineering"]);
    const group = await keycloak.get<{ realmRoles: string[] }>(
      "/group-by-path/acme-corp/Engineering",
    );
    expect(group.realmRoles).toEqual(["acme-corp:Writer"]);

    // alice became the tenant's admin, so its page opens for them.
    await result(page).getByRole("link", { name: "acme-corp" }).click();
    await expect(page.getByRole("heading", { name: "acme-corp" })).toBeVisible();
  });

  test("the same template again is refused, and as a merge changes nothing", async ({ page }) => {
    await upload(page, tenantTemplate());
    await expect(page.getByText(/already exists\. Set if_exists: merge/)).toBeVisible();

    await upload(page, tenantTemplate({ options: ", if_exists: merge" }));
    await expect(page.getByText("acme-corp already matches this template")).toBeVisible();
    await expect(page.getByText(/^Already in place Tenant \(1\)/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Apply" })).toHaveCount(0);

    // The access checks can still be run on their own.
    await page.getByLabel(/^Reason/).fill("Quarterly review");
    await page.getByRole("button", { name: "Run checks" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Run checks" }).click();
    await expect(result(page).getByText("4 access checks passed", { exact: false })).toBeVisible();
  });

  test("merging adds only the new user", async ({ page, request }) => {
    const users = "  - {username: eve, email: eve@acme.example, groups: [Engineering]}";
    await upload(page, tenantTemplate({ options: ", if_exists: merge", users }));
    await apply(page, "Eve joined");
    await expect(result(page).getByText("Users: 1", { exact: true })).toBeVisible();
    await expect(result(page).getByText("OpenFGA relationships: 2")).toBeVisible();
    expect(await (await Keycloak.connect(request)).user("eve")).toBeDefined();
  });

  test("the audit export downloads what onboarding recorded", async ({ page }) => {
    const res = await page.request.get("/api/export/audit-logs?format=json");
    expect(res.status()).toBe(200);
    const reasons = JSON.stringify(await res.json());
    expect(reasons).toContain("New customer");
  });

  test("a tenant can be deprovisioned from its page", async ({ page, request }) => {
    await page.goto("/tenants/acme-corp");
    await page.getByRole("button", { name: "Deprovision" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Deprovision" }).click();
    await expect(page.getByText("Tenant deprovisioned.")).toBeVisible();
    await page.goto("/tenants");
    await expect(page.getByText("No tenants yet")).toBeVisible();

    // Its Keycloak groups and roles went with it; the accounts didn't.
    const keycloak = await Keycloak.connect(request);
    expect(await keycloak.get("/groups?search=acme-corp")).toEqual([]);
    expect(await keycloak.get("/roles?search=acme-corp:")).toEqual([]);
    expect(await keycloak.user("jane.doe")).toBeDefined();
  });
});

test("whoever creates a tenant can open and manage it", async ({ page }) => {
  await signIn(page, "alice");
  await page.goto("/tenants");
  await page.getByRole("button", { name: /new tenant|create tenant/i }).click();
  await page.getByRole("dialog").getByRole("textbox").first().fill("by-hand");
  await page.getByRole("dialog").getByRole("button", { name: /create|provision/i }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.goto("/tenants/by-hand");
  await expect(page.getByText(/Store ID/)).toBeVisible();
  await page.getByRole("button", { name: "Sync now" }).click();
  await expect(page.getByText("Already up to date.")).toBeVisible();

  // The history says who made a version by email, not by ID.
  await page.getByRole("button", { name: "Roll back to this" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Roll back" }).click();
  await expect(page.getByRole("cell", { name: "alice@example.com" })).toBeVisible();
});

test("the page fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await signIn(page, "alice");
  await upload(page, tenantTemplate());
  await expect(page.getByText("2. Preview")).toBeVisible();
  const overflow = () =>
    page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(await overflow()).toBeLessThanOrEqual(0);
  const header = page.locator("header").first();
  for (const part of [
    header.getByText("py-authz control panel"),
    header.getByRole("button", { name: "alice@example.com" }),
  ]) {
    await expect(part).toBeInViewport({ ratio: 1 });
    expect((await part.boundingBox())?.height).toBeLessThan(40); // one line
  }
});

test("someone without the operator role can't onboard", async ({ page }) => {
  await signIn(page, "bob");
  await expect(page.getByRole("link", { name: "Onboarding" })).toHaveCount(0);
  await page.goto("/onboarding");
  await expect(page.getByText(/You need system#operator/)).toBeVisible();
  expect((await page.request.get("/api/onboarding/template")).status()).toBe(403);
});
