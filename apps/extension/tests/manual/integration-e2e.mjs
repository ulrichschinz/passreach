/* eslint-disable -- manual sprint script */
// @ts-nocheck -- manual sprint script, untyped on purpose
// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Integration smoke (sprint alpha): the REAL extension build (PR_CLIENT=real,
// PR_DEV_HOSTS=1) signs in through the setup form against a running
// passreachd, lists the items, and fills the T-03 page
// https://community.forum.test/login.html from the popup. The account must
// hold a login "Forum Test" (https://community.forum.test, user
// forum-tester, password forum-test-pw-42) plus "Login One"/"Login Two".
// Sprint integration smoke: real extension build against passreachd.
// usage: node ext-e2e.mjs <repo> <serverUrl> <kitFile> <password>
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";

const [repo, serverUrl, kitFile, password] = process.argv.slice(2);
const require = createRequire(join(repo, "apps/extension/package.json"));
const { chromium } = require("@playwright/test");
const kit = readFileSync(kitFile, "utf8").trim();
const sites = join(repo, "tests/sites/hosts");
const work = mkdtempSync(join(tmpdir(), "pr-int-e2e-"));
const ext = join(work, "ext");
cpSync(join(repo, "target/extension-chromium"), ext, { recursive: true });
const manifest = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
// Automation cannot click the toolbar button (activeTab); grant *.test instead.
manifest.host_permissions = [...(manifest.host_permissions ?? []), "https://*.test/*"];
writeFileSync(join(ext, "manifest.json"), JSON.stringify(manifest, null, 2));

const context = await chromium.launchPersistentContext(join(work, "profile"), {
  headless: true,
  channel: "chromium",
  locale: "en-US",
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
});
let failures = 0;
const check = (ok, what) => {
  if (!ok) failures += 1;
  console.log(`${ok ? "OK  " : "FAIL"} ${what}`);
};
try {
  // T-03 pages served on the default https port, so the item is a Match.
  await context.route(/^https:\/\/[a-z0-9.-]+\.test\/.*/, (route) => {
    const u = new URL(route.request().url());
    try {
      const body = readFileSync(join(sites, u.hostname, u.pathname.replace(/^\//, "") || "index.html"));
      return route.fulfill({ status: 200, contentType: "text/html", body });
    } catch {
      return route.fulfill({ status: 404, body: "" });
    }
  });
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  const base = /^chrome-extension:\/\/[a-p]{32}/.exec(worker.url())[0];
  const send = (page, kind, params) => page.evaluate(([k, p]) => chrome.runtime.sendMessage({ v: 1, kind: k, params: p }), [kind, params]);
  /** The page the popup shows, as every request about it must name it (ADR 0715). */
  const pageOf = async (page) => {
    const { origin, tabId } = (await send(page, "popup.open", {})).value.page;
    return { origin, tabId };
  };

  // Setup page -> "I already have an account" -> server URL, kit link, password.
  const setup = await context.newPage();
  await setup.goto(`${base}/setup.html`);
  await setup.getByRole("button", { name: /I already have an account|Ich habe schon ein Konto/ }).click({ timeout: 10000 });
  await setup.getByLabel(/Server address|Serveradresse/).fill(serverUrl);
  await setup.getByLabel(/Account Secret Key or kit link|Kit-Link/).fill(kit);
  await setup.getByLabel(/master password|Master-Passwort/i).fill(password);
  await setup.getByRole("button", { name: /^(Sign in|Anmelden)$/ }).click();
  let state;
  for (let i = 0; i < 60; i++) {
    await setup.waitForTimeout(500);
    state = await send(setup, "app.state", {});
    if (state?.value?.status?.lock === "unlocked") break;
  }
  check(state?.value?.status?.lock === "unlocked", `sign-in through the setup form (lock=${state?.value?.status?.lock}, demo=${state?.value?.demo})`);
  if (state?.value?.status?.lock !== "unlocked") console.log("setup page text:", (await setup.locator("body").innerText()).slice(0, 600).replace(/\n/g, " | "));
  const vault = await context.newPage();
  await vault.goto(`${base}/vault.html`);
  const sync = await send(vault, "sync.now", {});
  check(sync?.ok === true, `sync.now ${JSON.stringify(sync).slice(0, 120)}`);
  const list = await send(vault, "vault.list", { filter: { view: "all", sort: "name" } });
  const names = (list?.value ?? []).map((x) => x.name);
  check(["Login One", "Login Two", "Forum Test"].every((n) => names.includes(n)), `vault lists the CLI items: ${JSON.stringify(names)}`);

  // Popup on the T-03 login page: the Forum item is a hit, the list shows items.
  const site = await context.newPage();
  await site.goto("https://community.forum.test/login.html");
  const popup = await context.newPage();
  await popup.goto(`${base}/popup.html`);
  await site.bringToFront();
  await popup.reload();
  await popup.waitForTimeout(1500);
  const opened = await send(popup, "popup.open", {});
  const hits = (opened?.value?.hits ?? []).map((x) => x.name);
  const recent = (opened?.value?.recent ?? []).map((x) => x.name);
  check(hits.includes("Forum Test"), `popup hits on the page: ${JSON.stringify(hits)}; others: ${JSON.stringify(recent)}`);
  const text = await popup.locator("body").innerText();
  check(/Forum Test/.test(text) && /Login One/.test(text) && /Login Two/.test(text), `popup UI lists the items (${text.slice(0, 200).replace(/\n/g, " | ")})`);

  // Fill: Enter on the first hit in the real popup.
  await popup.keyboard.press("Enter");
  await site.waitForTimeout(1500);
  const user = await site.locator('input[name="username"]').inputValue();
  const pass = await site.locator('input[name="password"]').inputValue();
  check(user === "forum-tester" && pass === "forum-test-pw-42", `popup Enter fills the T-03 page (username=${user}, password written=${pass !== ""})`);
  if (pass === "") {
    const id = (opened?.value?.hits ?? []).find((x) => x.name === "Forum Test")?.id;
    const p2 = await context.newPage();
    await p2.goto(`${base}/popup.html`);
    await site.bringToFront();
    const r = await send(p2, "fill.item", { id, confirm: "none", page: await pageOf(p2) });
    console.log("fill.item by message:", JSON.stringify(r));
  }
} catch (e) {
  failures += 1;
  console.log("ERROR", e);
} finally {
  await context.close();
  rmSync(work, { recursive: true, force: true });
}
console.log(failures === 0 ? "ext-e2e: all OK" : `ext-e2e: ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
