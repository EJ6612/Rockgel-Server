// SPDX-License-Identifier: AGPL-3.0-or-later
// The web portal (SRS R12.8) in a real browser: every page and action, with the security headers of
// docs/cloud-api.md ("Web portal", "Security") in force. Each test makes its own account.
const { test: base, expect } = require("@playwright/test");
const { api, createAccount, b64 } = require("./helpers");
const { PORTAL, OTHER_ORIGIN } = require("./config");
const crypto = require("crypto");

// Every test fails on a console error or warning, or an uncaught error, other than the expected answers
// to "is there a session?" and a wrong password (401). A CSP or Trusted Types violation shows up here. It
// also fails if the browser asks for /favicon.ico: the pages carry their icon, as the CSP needs.
// Messages from "debugger eval code" come from Playwright's own scripts in the page (Firefox warns when they
// measure the page before it has loaded), not from the page's, so they don't count.
const test = base.extend({
  expectedError: [401, { option: true }], // the one error answer a test may get
  problems: [async ({ page, expectedError }, use, testInfo) => {
    const problems = [];
    // Requests not yet answered, and requests the browser reports as failed: printed if the test fails.
    // (Chromium can report a request as aborted after its answer arrived, when the test proxy closes the
    // connection, so on their own they mean nothing.)
    const pending = new Map();
    const failed = [];
    page.on("request", (r) => {
      pending.set(r, Date.now());
      if (new URL(r.url()).pathname === "/favicon.ico") problems.push("request: " + r.url());
    });
    page.on("requestfinished", (r) => pending.delete(r));
    page.on("requestfailed", (r) => {
      pending.delete(r);
      failed.push(`${r.method()} ${r.url()}: ${r.failure()?.errorText}`);
    });
    page.on("console", (m) => {
      if ((m.type() === "error" || m.type() === "warning") && !new RegExp(`\\b(401|${expectedError})\\b`).test(m.text()) &&
          !m.text().includes('file: "debugger eval code"')) {
        problems.push(m.type() + ": " + m.text());
      }
    });
    page.on("pageerror", (e) => problems.push("uncaught: " + e.message));
    await use(problems);
    if (testInfo.status !== testInfo.expectedStatus) {
      for (const [r, at] of pending) {
        console.log(`[${testInfo.project.name}] unanswered after ${Date.now() - at} ms: ${r.method()} ${r.url()}`);
      }
      for (const f of failed) console.log(`[${testInfo.project.name}] request failed: ${f}`);
    }
    expect(problems, "console errors and warnings").toEqual([]);
  }, { auto: true }],
});

const main = (page) => page.locator("#main");

// putCloud uploads a first team cloud of size bytes to a group mailbox, as a partner's device does.
function putCloud(account, mailbox, size) {
  return api("PUT", "/v2/mailboxes/" + mailbox + "/cloud", account.key, new Uint8Array(size),
    { "Rockgel-Cloud-Base": "0", "Rockgel-Cloud-Epoch": "1" });
}

async function signIn(page, account, { path = "/account", recovery = false } = {}) {
  await page.goto(path);
  await expect(main(page)).toContainText("Sign in to your Rockgel account");
  await page.fill("#username", account.username);
  if (recovery) {
    await main(page).getByRole("button", { name: "Use recovery code instead" }).click();
    await page.fill("#secret", account.recoveryCode.toLowerCase()); // typed loosely: dashes, lower case
  } else {
    await page.fill("#secret", account.password);
  }
  await main(page).getByRole("button", { name: "Sign in", exact: true }).click();
}

// confirm answers the password question a change asks before it happens.
async function confirm(page, account, label) {
  const form = page.locator("form.confirm");
  await form.locator("input[type=password]").fill(account.password);
  await form.getByRole("button", { name: label, exact: true }).click();
}

test("signs in, signs a device out and signs out", async ({ page, context }) => {
  const account = await createAccount("Pw");
  await signIn(page, account);
  await expect(main(page)).toContainText("Devices");
  await expect(main(page)).toContainText("Test phone");
  await expect(main(page)).toContainText("web portal"); // this sign-in, in the history

  await main(page).getByRole("button", { name: "Sign out", exact: true }).click();
  await confirm(page, account, "Sign out Test phone");
  await expect(main(page)).toContainText("No device is signed in.");
  expect((await api("GET", "/v2/account", account.key)).status).toBe(401);

  await page.locator("#signout").click();
  await expect(main(page)).toContainText("Sign in to your Rockgel account");
  await expect(page.locator("#nav")).toBeHidden();
  expect(await context.cookies()).toEqual([]);
  // The session is gone on the server too: a reload asks to sign in again.
  await page.reload();
  await expect(main(page)).toContainText("Sign in to your Rockgel account");
});

test("signs in with the recovery code", async ({ page }) => {
  const account = await createAccount("Rc");
  await signIn(page, account, { recovery: true });
  await expect(main(page)).toContainText("Devices");
});

test("refuses a wrong password", async ({ page }) => {
  const account = await createAccount("Wp");
  await signIn(page, { ...account, password: "not the password" });
  await expect(main(page).getByRole("alert")).toHaveText("wrong username or password");
  await expect(main(page).getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
});

test.describe("after 10 wrong passwords from this address", () => {
  test.use({ expectedError: 429 });

  test("says so, and the recovery code still signs in", async ({ page }) => {
    const account = await createAccount("Lk");
    for (let i = 0; i < 10; i++) {
      const wrong = await api("POST", "/v2/sessions", null, { username: account.username, loginKey: b64(crypto.randomBytes(32)),
        device: { id: b64(crypto.randomBytes(16)), keyHash: b64(crypto.randomBytes(32)), name: "Guess", platform: "other" } });
      expect(wrong.status).toBe(401);
    }
    await signIn(page, account);
    await expect(main(page).getByRole("alert")).toHaveText(
      "too many failed sign-ins for this username from this address; try again later, or use the recovery code");
    await main(page).getByRole("button", { name: "Use recovery code instead" }).click();
    await page.fill("#secret", account.recoveryCode);
    await main(page).getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(main(page)).toContainText("Devices");
  });
});

test("waits for approval in the app", async ({ page }) => {
  const account = await createAccount("Ap");
  expect((await api("PUT", "/v2/account/settings", account.key, { requireApproval: true })).status).toBe(204);
  await signIn(page, account);
  await expect(main(page)).toContainText("Approve this sign-in in the app");
  const shown = await main(page).locator(".code").textContent();

  // The signed-in phone sees the same code, and approves.
  const list = await api("GET", "/v2/account/approvals", account.key);
  expect(list.body.approvals).toHaveLength(1);
  expect(list.body.approvals[0].code).toBe(shown);
  expect((await api("POST", "/v2/account/approvals/" + list.body.approvals[0].id, account.key, { approve: true })).status).toBe(204);
  await expect(main(page)).toContainText("Devices"); // the page checks every 3 seconds
});

test("shows the teams and moves between pages", async ({ page }) => {
  const account = await createAccount("Tm");
  const mailbox = b64(crypto.randomBytes(32));
  expect((await api("PUT", "/v2/mailboxes/" + mailbox, account.key, { kind: "group" })).status).toBe(201);
  expect((await putCloud(account, mailbox, 2048)).status).toBe(200);
  const vendor = await createAccount("Vn");
  const vendorBox = b64(crypto.randomBytes(32));
  expect((await api("PUT", "/v2/mailboxes/" + vendorBox, account.key, { kind: "vendor" })).status).toBe(201);
  expect((await api("PUT", "/v2/mailboxes/" + vendorBox + "/grants/accounts/" + vendor.id, account.key, { role: "reader" })).status).toBe(204);
  await signIn(page, account, { path: "/account/teams" });
  await expect(main(page)).toContainText("Your wedding teams");
  await expect(main(page)).toContainText("Team 1 (you're a partner)");
  await expect(main(page)).toContainText("Vendors: " + vendor.username);
  // The server makes the first backup the day after a change, so a team made today has none yet.
  await expect(main(page)).toContainText("Team cloud backups: none yet");
  await expect(main(page)).toContainText("Space on the server: 2.0 KB");

  const nav = page.locator("#nav");
  await nav.getByRole("link", { name: "Account" }).click();
  await expect(main(page)).toContainText("Devices");
  await expect(nav.getByRole("link", { name: "Account" })).toHaveAttribute("aria-current", "page");
  await nav.getByRole("link", { name: "Delete" }).click();
  await expect(main(page)).toContainText("Delete my team's data on the server");
});

test("deletes the team's data with its team cloud, then the account", async ({ page, context }) => {
  const account = await createAccount("Dl");
  const mailbox = b64(crypto.randomBytes(32));
  expect((await api("PUT", "/v2/mailboxes/" + mailbox, account.key, { kind: "group" })).status).toBe(201);
  expect((await putCloud(account, mailbox, 3)).status).toBe(200);
  await signIn(page, account, { path: "/account/delete" });
  await expect(main(page)).toContainText("Delete your data");
  await expect(main(page)).not.toContainText("Delete my cloud backups");

  // A wrong password changes nothing.
  await main(page).getByRole("button", { name: "Delete the team's data" }).click();
  await confirm(page, { ...account, password: "not the password" }, "Delete the team's data");
  await expect(page.locator("form.confirm").getByRole("alert")).toHaveText("wrong password");
  expect((await api("GET", "/v2/mailboxes/" + mailbox + "/cloud", account.key)).status).toBe(200);

  await confirm(page, account, "Delete the team's data");
  await expect(main(page)).toContainText("Your team's data was deleted from the server.");
  expect((await api("GET", "/v2/mailboxes/" + mailbox + "/cloud", account.key)).status).toBe(404);

  await page.locator("#nav").getByRole("link", { name: "Delete" }).click();
  await main(page).getByRole("button", { name: "Delete my account" }).click();
  await confirm(page, account, "Delete my account");
  await expect(main(page)).toContainText("Your account was deleted");
  expect((await api("GET", "/v2/account", account.key)).status).toBe(401);
  expect(await context.cookies()).toEqual([]);
});

test("the privacy policy and terms of use need no script", async ({ browser }) => {
  const context = await browser.newContext({ javaScriptEnabled: false, ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await page.goto(PORTAL + "/privacy");
  await expect(page.locator("h1")).toContainText("What the Rockgel server stores");
  await page.goto(PORTAL + "/terms");
  await expect(page.locator("h1")).not.toBeEmpty();
  await context.close();
});

test("Trusted Types refuse injected HTML where the browser has them", async ({ page, problems }) => {
  await page.goto("/account");
  await expect(main(page)).toContainText("Sign in to your Rockgel account");
  const result = await page.evaluate(() => {
    if (!window.trustedTypes) return "not supported";
    try {
      document.createElement("div").innerHTML = "<b>injected</b>";
      return "allowed";
    } catch (e) {
      return e.name;
    }
  });
  test.info().annotations.push({ type: "Trusted Types", description: result });
  expect(["TypeError", "not supported"]).toContain(result);
  problems.length = 0; // the refusal is reported on the console, on purpose
});

test("a page on another site that opens the portal gets no handle on it", async ({ page }) => {
  // OTHER_ORIGIN is the same server under another name, so another origin.
  await page.goto(OTHER_ORIGIN + "/v2/info");
  const check = (url) => page.evaluate(async (u) => {
    const w = window.open(u);
    await new Promise((r) => setTimeout(r, 3000));
    const severed = w === null || w.closed;
    if (!severed) w.close();
    return severed;
  }, url);
  expect(await check(PORTAL + "/privacy"), "the portal (Cross-Origin-Opener-Policy)").toBe(true);
  // A page without the header keeps the handle, which shows the check above can fail.
  expect(await check(PORTAL + "/v2/info"), "a page without the header").toBe(false);
});

// The invite page (R11.8f), which shares the server's origin. It reads the invite from after the "#".
test.describe("the invite page", () => {
  const secret = b64(crypto.randomBytes(32)); // 43 characters, as in a real invite

  test("hands a viewer's invite to the app", async ({ page }) => {
    await page.goto("/join#v2.viewer." + secret);
    await expect(page.locator("#ok")).toBeVisible();
    await expect(page.locator("#role")).toHaveText("a viewer");
    await expect(page.locator("#no-account")).toBeVisible();
    await expect(page.locator("#account")).toBeHidden();
    await expect(page.locator("#bad")).toBeHidden();
    await expect(page.locator("#open")).toHaveAttribute("href",
      "rockgel://join/v2?server=" + encodeURIComponent(PORTAL) + "&r=viewer&s=" + secret);
  });

  test("says a partner needs an account", async ({ page }) => {
    await page.goto("/join#v2.partner." + secret);
    await expect(page.locator("#role")).toHaveText("a partner");
    await expect(page.locator("#account")).toBeVisible();
    await expect(page.locator("#no-account")).toBeHidden();
  });

  test("asks for the whole link when it is incomplete", async ({ page }) => {
    await page.goto("/join#v2.partner." + secret.slice(0, 20));
    await expect(page.locator("#bad")).toBeVisible();
    await expect(page.locator("#ok")).toBeHidden();
  });
});
