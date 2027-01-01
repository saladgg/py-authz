import { defineConfig, devices } from "@playwright/test";

/**
 * Run through `make panel-e2e` (`e2e/run.py`), which starts a real
 * control-plane API and a production build of this app against a
 * throwaway Keycloak realm, OpenFGA store and Postgres database, and
 * passes their addresses in through the environment.
 */
const baseURL = process.env.PANEL_URL;
if (!baseURL) throw new Error("PANEL_URL is not set: run these tests with `make panel-e2e`");

export default defineConfig({
  testDir: "./e2e",
  outputDir: "./test-results/playwright",
  // One backend, and later steps build on tenants earlier ones created.
  workers: 1,
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  use: {
    ...devices["Desktop Chrome"],
    baseURL,
    // `make panel-e2e-watch`: slow enough to follow.
    launchOptions: { slowMo: Number(process.env.SLOW_MO ?? 0) },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
});
