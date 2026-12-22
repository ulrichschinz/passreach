/* eslint-disable -- manual sprint script, see header */
// @ts-nocheck -- manual sprint script (E-05 cut), untyped on purpose
// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// End-to-end check of the basic fill (E-05 sprint cut) in Chromium with the
// built extension against the T-03 pages (tests/sites, ports 47080/47443).
// Usage (after `node build/build.mjs`): node tests/manual/fill-e2e.mjs
//
// Automation cannot click the toolbar button, so activeTab is never
// granted here; the script loads a COPY of target/extension-chromium with
// host permissions for *.test added. The shipped manifest has none.
// The demo items are saved for port 443, the test pages run on 47443, so
// for the background every page is Unrelated: the script checks that a
// plain fill is refused ("needsConfirm") and that the confirmed fill
// (the popup's warning path) writes the right fields.

import { spawn } from "node:child_process";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "@playwright/test";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "../../../..");
const build = join(repo, "target", "extension-chromium");
const work = mkdtempSync(join(tmpdir(), "pr-fill-e2e-"));
const ext = join(work, "ext");
cpSync(build, ext, { recursive: true });
const manifest = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
manifest.host_permissions = ["https://*.test/*", "http://*.test/*"];
writeFileSync(join(ext, "manifest.json"), JSON.stringify(manifest, null, 2));

// The T-03 pages with a top-frame fill case of a hit that writes only a
// username and/or a password (the same selection as tests/fill-detect.spec.ts).
const sites = join(repo, "tests/sites/hosts");
const PAGES = [];
for (const host of readdirSync(sites)) {
  for (const name of readdirSync(join(sites, host))) {
    if (!name.endsWith(".json")) continue;
    const e = JSON.parse(readFileSync(join(sites, host, name), "utf8"));
    if (e.kind !== "form" || e.render !== "static" || e.fields === undefined) continue;
    if (e.fields.some((f) => (f.frame ?? "top") !== "top" || f.shadow !== undefined)) continue;
    const fc = e.fill?.find((c) => c.outcome === "fill" && c.level === "hit" && (c.frame ?? "top") === "top" && c.carried !== true);
    if (fc?.values === undefined) continue;
    const kinds = Object.values(fc.values);
    if (kinds.length === 0 || !kinds.every((k) => k === "username" || k === "password")) continue;
    PAGES.push({ url: e.served.origin + e.served.path, fields: e.fields, values: fc.values });
  }
}

// Pages with login or card fields inside iframes (same-origin, cross-origin
// or opaque): this cut fills the top frame only, so no frame field may
// receive a value, whatever was confirmed.
const FRAMED = [];
for (const host of readdirSync(sites)) {
  for (const name of readdirSync(join(sites, host))) {
    if (!name.endsWith(".json")) continue;
    const e = JSON.parse(readFileSync(join(sites, host, name), "utf8"));
    if (e.render !== "static" || e.frames === undefined || e.fields === undefined) continue;
    const inFrames = e.fields.filter((f) => (f.frame ?? "top") !== "top" && f.shadow === undefined);
    if (inFrames.length > 0) FRAMED.push({ url: e.served.origin + e.served.path, frames: e.frames, fields: inFrames });
  }
}

const server = spawn(process.execPath, [join(repo, "tests/sites/serve.mjs")], { stdio: ["ignore", "pipe", "inherit"] });
await new Promise((ok) => {
  server.stdout.on("data", (d) => {
    if (/47443/.test(String(d))) ok(undefined);
  });
  setTimeout(ok, 4000);
});

const context = await chromium.launchPersistentContext(join(work, "profile"), {
  headless: true,
  channel: "chromium",
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, "--host-resolver-rules=MAP *.test 127.0.0.1", "--ignore-certificate-errors"],
});
let failures = 0;
try {
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  const base = /^chrome-extension:\/\/[a-p]{32}/.exec(worker.url())[0];
  const send = (page, kind, params) => page.evaluate(([k, p]) => chrome.runtime.sendMessage({ v: 1, kind: k, params: p }), [kind, params]);
  /** The page the popup shows, as every request about it must name it (ADR 0715). */
  const pageOf = async (page) => {
    const { origin, tabId } = (await send(page, "popup.open", {})).value.page;
    return { origin, tabId };
  };

  const vault = await context.newPage();
  await vault.goto(`${base}/vault.html`);
  console.log("demo.reset", JSON.stringify(await send(vault, "demo.reset", { scenario: "unlocked", extraItems: 0 })).slice(0, 80));
  const popup = await context.newPage();
  await popup.goto(`${base}/popup.html`);
  const found = await send(popup, "vault.search", { query: "Forum", filter: null });
  const bank = found.value.find((x) => x.name === "Forum");
  const detail = await send(popup, "vault.get", { id: bank.id });
  const field = (k) => detail.value.item.fields.find((f) => f.kind === k);
  const userField = field("username");
  const username = userField.value.kind === "plain" ? userField.value.value : (await send(popup, "vault.reveal", { handle: userField.value.handle })).value;
  const password = (await send(popup, "vault.reveal", { handle: field("password").value.handle })).value;

  const site = await context.newPage();
  for (const { url, fields, values } of PAGES) {
    const resp = await site.goto(url).catch(() => null);
    if (resp === null || !resp.ok()) {
      console.log(`SKIP ${url} (not served)`);
      continue;
    }
    await site.bringToFront();
    const plain = await send(popup, "fill.item", { id: bank.id, confirm: "none", page: await pageOf(popup) });
    const confirmed = await send(popup, "fill.item", { id: bank.id, confirm: "unrelated", page: await pageOf(popup) });
    let right = true;
    for (const f of fields) {
      const v = await site.locator(f.css).first().inputValue().catch(() => "");
      const want = values[f.id] === "username" ? username : values[f.id] === "password" ? password : undefined;
      if (want !== undefined ? v !== want : v === username || v === password) right = false;
    }
    const ok = plain.value?.outcome === "needsConfirm" && confirmed.value?.outcome === "filled" && right;
    if (!ok) failures += 1;
    console.log(`${ok ? "OK  " : "FAIL"} ${url} plain=${plain.value?.outcome ?? JSON.stringify(plain)} confirmed=${confirmed.value?.outcome ?? JSON.stringify(confirmed)} fields=${right ? "right" : "WRONG"}`);
  }
  for (const { url, frames, fields } of FRAMED) {
    const resp = await site.goto(url).catch(() => null);
    if (resp === null || !resp.ok()) {
      console.log(`SKIP ${url} (not served)`);
      continue;
    }
    await site.waitForTimeout(300);
    await site.bringToFront();
    const confirmed = await send(popup, "fill.item", { id: bank.id, confirm: "unrelated", page: await pageOf(popup) });
    let clean = true;
    for (const f of fields) {
      let scope = site;
      for (const sel of frames[f.frame].path) scope = scope.frameLocator(sel);
      const v = await scope.locator(f.css).first().inputValue({ timeout: 2000 }).catch(() => "");
      if (v === username || v === password) clean = false;
    }
    if (!clean) failures += 1;
    console.log(`${clean ? "OK  " : "FAIL"} frames untouched ${url} outcome=${confirmed.value?.outcome ?? JSON.stringify(confirmed)}`);
  }

  // Levels on default ports: Playwright serves the T-03 files for
  // https://<host>/ and http://<host>/ (ports 443/80), where the demo
  // items are saved, so Match, Related, Unrelated and http are real.
  await context.route(/^https?:\/\/[a-z0-9.-]+\.test\/.*/, (route) => {
    const u = new URL(route.request().url());
    try {
      const body = readFileSync(join(sites, u.hostname, u.pathname.replace(/^\//, "") || "index.html"));
      return route.fulfill({ status: 200, contentType: u.pathname.endsWith(".html") ? "text/html" : "application/octet-stream", body });
    } catch {
      return route.fulfill({ status: 404, body: "" });
    }
  });
  const byName = async (n) => (await send(popup, "vault.search", { query: n, filter: null })).value.find((x) => x.name === n).id;
  const shop = await byName("Shop");
  const LEVELS = [
    // url, item, confirm, expected outcome
    ["https://community.forum.test/login.html", bank.id, "none", "filled"],
    ["http://community.forum.test/login.html", bank.id, "none", "needsConfirm"],
    ["http://community.forum.test/login.html", bank.id, "related", "needsConfirm"],
    ["http://community.forum.test/login.html", bank.id, "unrelated", "filled"],
    ["https://accounts.shop.test/passwort-aendern.html", shop, "none", "needsConfirm"],
    ["https://accounts.shop.test/passwort-aendern.html", shop, "related", "filled"],
    ["https://www.mail.test/signin-password.html", bank.id, "none", "needsConfirm"],
    ["https://www.mail.test/signin-password.html", bank.id, "related", "needsConfirm"],
    ["https://www.mail.test/signin-password.html", bank.id, "unrelated", "filled"],
  ];
  for (const [url, id, confirm, want] of LEVELS) {
    await site.goto(url);
    await site.bringToFront();
    const r = await send(popup, "fill.item", { id, confirm, page: await pageOf(popup) });
    const got = r.value?.outcome ?? JSON.stringify(r);
    const pw = await site.locator('input[type="password"]').first().inputValue().catch(() => "");
    const ok = got === want && (want === "filled") === (pw !== "");
    if (!ok) failures += 1;
    console.log(`${ok ? "OK  " : "FAIL"} level ${url} confirm=${confirm} outcome=${got} (want ${want}) passwordWritten=${pw !== ""}`);
  }

  // The real popup UI: open on a Match page, the hit is under "Hier";
  // Enter fills it (the row's main action), as does "Ausfüllen" in the quick view.
  await site.goto("https://community.forum.test/login.html");
  await site.bringToFront();
  await popup.reload();
  await popup.waitForTimeout(800);
  if (process.env.FILL_DEBUG) console.log("popup before:", (await popup.locator("body").innerText()).slice(0, 400).replace(/\n/g, " | "));
  await popup.keyboard.press("Enter");
  await site.waitForTimeout(1200);
  // The popup closes itself after a successful fill.
  console.log(`popup closed itself after the fill: ${String(popup.isClosed())}`);
  const uiPw = await site.locator('input[type="password"]').first().inputValue().catch(() => "");
  const uiOk = uiPw === password;
  if (!uiOk) failures += 1;
  console.log(`${uiOk ? "OK  " : "FAIL"} popup Enter on the hit fills (password written: ${uiPw !== ""})`);

  // The quick view's "Ausfüllen" button (Shift+Enter opens the quick view).
  await site.goto("https://community.forum.test/login.html");
  await site.bringToFront();
  const popup2 = await context.newPage();
  await popup2.goto(`${base}/popup.html`);
  await site.bringToFront();
  await popup2.reload();
  await popup2.waitForTimeout(800);
  await popup2.keyboard.press("Shift+Enter");
  await popup2.getByRole("button", { name: /^(Ausfüllen|Fill in)$/ }).click({ timeout: 3000 }).catch((e) => console.log(`no Ausfüllen button: ${String(e).slice(0, 120)}`));
  await site.waitForTimeout(1200);
  const qvPw = await site.locator('input[type="password"]').first().inputValue().catch(() => "");
  if (qvPw !== password) failures += 1;
  console.log(`${qvPw === password ? "OK  " : "FAIL"} quick view "Ausfüllen" fills (password written: ${qvPw !== ""})`);
} finally {
  await context.close();
  server.kill();
  rmSync(work, { recursive: true, force: true });
}
console.log(failures === 0 ? "fill-e2e: all OK" : `fill-e2e: ${String(failures)} failed`);
process.exit(failures === 0 ? 0 : 1);
