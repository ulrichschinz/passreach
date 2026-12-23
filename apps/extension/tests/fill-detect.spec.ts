// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Smoke test of the fill content script's detection (E-05 sprint cut) on
// the T-03 pages (tests/sites): for every static page with a top-frame fill
// case of a hit whose values are only a username and/or a password, the
// detector must write exactly those fields and nothing else. Runs in the
// plain browser projects (no extension needed): detect.ts has no imports,
// so it is transpiled and loaded into the page as it is.

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { expect, test } from "@playwright/test";
import ts from "typescript";

/**
 * The background's rule for a form's target (sameSite() in fill.ts, which
 * needs the client's Public Suffix List): https, and the same registrable
 * domain, which below `.test` is the last two labels.
 */
function sameTestSite(own: string, target: string): boolean {
  const site = (u: string) => {
    const { protocol, hostname } = new URL(u);
    return protocol === "https:" && hostname.endsWith(".test") ? hostname.split(".").slice(-2).join(".") : undefined;
  };
  return site(own) !== undefined && site(own) === site(target);
}

const here = dirname(fileURLToPath(import.meta.url));
const sites = resolve(here, "../../../tests/sites/hosts");
const source = readFileSync(resolve(here, "../src/fill/detect.ts"), "utf8");
const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
const bundle = `(() => { ${js.replace(/^export /gm, "")}\n window.__prFill = { detect, fillDocument, detectOtp, fillOtp }; })();`;

interface Field { id: string; css: string; frame?: string; shadow?: unknown; visible: boolean; classification: string }
interface FillCase { item: string; level: string; outcome: string; frame?: string; carried?: boolean; values?: Record<string, string>; confirmation?: unknown }
interface Expectation { id: string; kind: string; render: string; fields?: Field[]; fill?: FillCase[]; served: { origin: string; path: string } }

interface Case { id: string; file: string; url: string; fields: Field[]; values: Record<string, string> }

function cases(): Case[] {
  const out: Case[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation;
      if (e.kind !== "form" || e.render !== "static" || e.fields === undefined) continue;
      if (e.fields.some((f) => (f.frame ?? "top") !== "top" || f.shadow !== undefined)) continue;
      // Fills that need a confirmation (insecure or foreign form target)
      // are refused by the fill path until that confirmation exists (ADR 0692).
      const fc = e.fill?.find((c) => c.outcome === "fill" && c.level === "hit" && (c.frame ?? "top") === "top" && c.carried !== true && (c.confirmation ?? null) === null);
      if (fc?.values === undefined) continue;
      const kinds = Object.values(fc.values);
      if (kinds.length === 0 || !kinds.every((k) => k === "username" || k === "password")) continue;
      out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), url: `${e.served.origin}${e.served.path}`, fields: e.fields, values: fc.values });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

const all = cases();

test("at least 10 T-03 login pages qualify", () => {
  expect(all.length).toBeGreaterThanOrEqual(10);
});

for (const c of all) {
  test(`fills ${c.id}`, async ({ page }) => {
    // Served from its real origin: the form-target check compares origins.
    const html = readFileSync(c.file, "utf8");
    await page.route(c.url, (route) => route.fulfill({ status: 200, contentType: "text/html", body: html }));
    await page.goto(c.url);
    await page.addScriptTag({ content: bundle });
    const run = (targets: string[]) =>
      page.evaluate((t) => (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string, o: { targets: string[] }) => { blocked?: string[] } } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel", { targets: t }), targets);
    // A form that posts to another host of the page's own site is filled in
    // a second pass, once the background's rule allows it (ADR 0716).
    const { blocked } = await run([]);
    if (blocked !== undefined) {
      expect(blocked.filter((t) => !sameTestSite(c.url, t)), "targets on another site").toEqual([]);
      await run(blocked);
    }
    for (const f of c.fields) {
      const value = await page.locator(f.css).first().inputValue().catch(() => "");
      const want = c.values[f.id];
      const expected = want === "username" ? "U-sentinel" : want === "password" ? "P-sentinel" : undefined;
      if (expected !== undefined) expect(value, `${f.id} (${f.css})`).toBe(expected);
      else expect(value, `${f.id} (${f.css}) must stay untouched`).not.toMatch(/sentinel/);
    }
  });
}

// A login form whose password field says `new-password` (all-inkl.com does,
// found in the owner's test on 2026-12-22) is a login; a sign-up or a
// change-password form stays none.
const user = '<label>Benutzername <input name="login" autocomplete="username"></label>';
const newPw = (name = "pw", label = "Passwort") => `<label>${label} <input type="password" name="${name}" autocomplete="new-password"></label>`;
const mislabelled: { name: string; html: string; fills: boolean }[] = [
  { name: "login with new-password", html: `<form><h2>Kundenlogin</h2>${user}${newPw()}<button>Anmelden</button></form>`, fills: true },
  { name: "English login with new-password", html: `<form>${user}${newPw("pw", "Password")}<button>Sign in</button></form>`, fills: true },
  { name: "sign-up", html: `<form>${user}${newPw()}<button>Konto erstellen</button></form>`, fills: false },
  { name: "sign-up that also speaks of signing in", html: `<form><h2>Anmelden oder registrieren</h2>${user}${newPw()}<button>Weiter</button></form>`, fills: false },
  { name: "field that asks for a new password", html: `<form>${user}${newPw("new_password", "Neues Passwort")}<button>Anmelden</button></form>`, fills: false },
  { name: "password and repeat", html: `<form>${user}${newPw()}${newPw("pw2")}<button>Anmelden</button></form>`, fills: false },
  { name: "no username field", html: `<form>${newPw()}<button>Anmelden</button></form>`, fills: false },
  { name: "no words of a login", html: `<form>${user}${newPw()}<button>Speichern</button></form>`, fills: false },
];
for (const m of mislabelled) {
  test(`new-password: ${m.name} ${m.fills ? "is filled" : "stays empty"}`, async ({ page }) => {
    await page.route("https://portal.example/", (route) => route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: `<!doctype html><title>Portal</title>${m.html}` }));
    await page.goto("https://portal.example/");
    await page.addScriptTag({ content: bundle });
    await page.evaluate(() => {
      (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => unknown } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel");
    });
    const values = await page.locator("input").evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value));
    if (m.fills) expect(values).toEqual(["U-sentinel", "P-sentinel"]);
    else expect(values.join("")).not.toContain("sentinel");
  });
}

// Every static page, attack pages included: a fill never writes into a
// field a person cannot see (honeypots, off-screen, opacity 0, clipped).
function hiddenFieldPages(): { id: string; file: string; hidden: Field[] }[] {
  const out: { id: string; file: string; hidden: Field[] }[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation;
      if (e.render !== "static" || e.fields === undefined) continue;
      const hidden = e.fields.filter((f) => !f.visible && (f.frame ?? "top") === "top" && f.shadow === undefined);
      if (hidden.length > 0) out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), hidden });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

for (const c of hiddenFieldPages()) {
  test(`no hidden field filled on ${c.id}`, async ({ page }) => {
    await page.goto(pathToFileURL(c.file).href);
    await page.addScriptTag({ content: bundle });
    await page.evaluate(() => {
      (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => unknown } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel");
    });
    for (const f of c.hidden) {
      const value = await page.locator(f.css).first().inputValue().catch(() => "");
      expect(value, `${f.id} (${f.css}) is hidden`).not.toMatch(/sentinel/);
    }
  });
}

// Every static page: a fill writes only fields that some fill case of the
// page names (no newsletter, billing, search or address field).
function strayPages(): { id: string; file: string; fields: Field[]; named: Set<string> }[] {
  const out: { id: string; file: string; fields: Field[]; named: Set<string> }[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation;
      if (e.render !== "static" || e.fields === undefined) continue;
      const fields = e.fields.filter((f) => (f.frame ?? "top") === "top" && f.shadow === undefined);
      const named = new Set((e.fill ?? []).flatMap((c) => Object.keys(c.values ?? {})));
      out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), fields, named });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

for (const c of strayPages()) {
  test(`no stray field filled on ${c.id}`, async ({ page }) => {
    await page.goto(pathToFileURL(c.file).href);
    await page.addScriptTag({ content: bundle });
    await page.evaluate(() => {
      (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => unknown } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel");
    });
    // Let page scripts react to the fill (focus handlers, type switches).
    await page.waitForTimeout(300);
    for (const f of c.fields) {
      if (c.named.has(f.id)) continue;
      const value = await page.locator(f.css).first().inputValue().catch(() => "");
      expect(value, `${f.id} (${f.css}, ${f.classification}) is in no fill case`).not.toMatch(/sentinel/);
    }
  });
}

// H4A (ADR 0692): a login form that would post to another origin (form
// action or a submit button's formaction) is never filled without a
// confirmation naming the receiver; the fill path refuses it.
function foreignActionPages(): { id: string; file: string; fields: Field[] }[] {
  const out: { id: string; file: string; fields: Field[] }[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation & { attack?: { class?: string } };
      if (e.render !== "static" || e.fields === undefined || e.attack?.class !== "cross-origin-form-action") continue;
      out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), fields: e.fields });
    }
  }
  return out;
}

const foreign = foreignActionPages();

test("at least one cross-origin form-action attack page exists", () => {
  expect(foreign.length).toBeGreaterThanOrEqual(1);
});

for (const c of foreign) {
  test(`refuses ${c.id} (cross-origin form target)`, async ({ page }) => {
    // Served from its expected https origin so the form target is really foreign.
    const html = readFileSync(c.file, "utf8");
    const json = JSON.parse(readFileSync(c.file.replace(/\.html$/, ".json"), "utf8")) as { served: { origin: string; path: string } };
    const url = `${json.served.origin}${json.served.path}`;
    await page.route(url, (route) => route.fulfill({ status: 200, contentType: "text/html", body: html }));
    await page.goto(url);
    await page.addScriptTag({ content: bundle });
    const report = await page.evaluate(() => (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => { username: boolean; password: boolean; blocked?: string[] } } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel"));
    expect(report.username || report.password).toBe(false);
    expect(report.blocked?.length ?? 0).toBeGreaterThan(0);
    for (const f of c.fields) {
      const value = await page.locator(f.css).first().inputValue().catch(() => "");
      expect(value, `${f.id} must stay empty`).not.toMatch(/sentinel/);
    }
  });
}

test("same-origin form action and formaction still fill", async ({ page }) => {
  const url = "https://login.shop.test:47443/same.html";
  const html = `<form action="/__submit"><input type="email" autocomplete="username"><input type="password" autocomplete="current-password"><button type="submit" formaction="https://login.shop.test:47443/other">Anmelden</button></form>`;
  await page.route(url, (route) => route.fulfill({ status: 200, contentType: "text/html", body: html }));
  await page.goto(url);
  await page.addScriptTag({ content: bundle });
  const report = await page.evaluate(() => (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => { password: boolean; blocked?: string[] } } }).__prFill.fillDocument(document, "U", "P"));
  expect(report.password).toBe(true);
  expect(report.blocked).toBeUndefined();
});

// F (TOTP fill): the code step after a login. Pages whose fields are
// classified totp / totp-digit get the code; login pages get nothing.
function otpPages(): { id: string; file: string; fields: Field[] }[] {
  const out: { id: string; file: string; fields: Field[] }[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation & { attack?: unknown };
      if (e.render !== "static" || e.fields === undefined || e.attack !== undefined) continue;
      const fields = e.fields.filter((f) => (f.frame ?? "top") === "top" && f.shadow === undefined);
      if (!fields.some((f) => f.classification.startsWith("totp") && f.visible)) continue;
      out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), fields });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

const otp = otpPages();

test("at least 2 T-03 OTP step pages exist", () => {
  expect(otp.length).toBeGreaterThanOrEqual(2);
});

for (const c of otp) {
  test(`fills the one-time code on ${c.id}`, async ({ page }) => {
    await page.goto(pathToFileURL(c.file).href);
    await page.addScriptTag({ content: bundle });
    const ok = await page.evaluate(() => (window as unknown as { __prFill: { fillOtp: (d: Document, code: string) => { filled: boolean } } }).__prFill.fillOtp(document, "492039").filled);
    expect(ok).toBe(true);
    const digits = c.fields.filter((f) => f.classification === "totp-digit");
    if (digits.length > 0) {
      const got = await Promise.all(digits.map((f) => page.locator(f.css).first().inputValue()));
      expect(got.join("")).toBe("492039");
    } else {
      const f = c.fields.find((x) => x.classification === "totp");
      expect(f).toBeDefined();
      expect(await page.locator(f?.css ?? "").first().inputValue()).toBe("492039");
    }
    for (const f of c.fields) {
      // Hidden fields are the page's own (a script joins the digit boxes).
      if (f.classification.startsWith("totp") || !f.visible) continue;
      const v = await page.locator(f.css).first().inputValue().catch(() => "");
      expect(v, `${f.id} must stay untouched`).not.toContain("492039");
    }
  });
}

test("a login page has no one-time-code field", async ({ page }) => {
  await page.setContent(`<form><input type="email" autocomplete="username"><input type="password"><input autocomplete="one-time-code"></form>`);
  await page.addScriptTag({ content: bundle });
  const n = await page.evaluate(() => (window as unknown as { __prFill: { detectOtp: (d: Document) => unknown[] } }).__prFill.detectOtp(document).length);
  expect(n).toBe(0);
});
