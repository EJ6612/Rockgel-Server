// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser checks of the web portal (README.md, "Browser checks of the web portal").
const { defineConfig, devices } = require("@playwright/test");
const { PORTAL } = require("./tests/config");

module.exports = defineConfig({
  testDir: "tests",
  timeout: 90_000, // each sign-in runs 600,000 PBKDF2 rounds in the browser
  expect: { timeout: 30_000 },
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0, // a flaky check hides real breakage: fix the cause instead
  workers: process.env.CI ? 2 : undefined,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: PORTAL,
    ignoreHTTPSErrors: true, // server.js's throwaway certificate
    trace: "retain-on-failure",
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
  ],
  webServer: {
    command: "node server.js",
    url: PORTAL + "/v2/info",
    ignoreHTTPSErrors: true,
    reuseExistingServer: !process.env.CI,
    timeout: 180_000, // includes building the server
    stdout: "ignore",
    stderr: "pipe",
  },
});
