// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Passkeys in the browser (E-09), Chromium (the replacement warning of
// SCR-17 also in Firefox): a minimal WebAuthn demo page
// on https://passkey.test (served by the test through request routing)
// calls navigator.credentials.create and get; the choice dialog opens, the
// user saves the passkey in PassReach and signs in with it, and the page
// receives a PublicKeyCredential whose client data carries the page's
// origin. "Browser or device" hands the call back to the browser.
//
// Needs a build with the https host permission (no prompt in tests):
//   PR_DEV_HOSTS=1 node build/build.mjs
// Without it the test is skipped. On the REAL client build
//   PR_CLIENT=real PR_WASM_PKG=<pkg> PR_DEV_HOSTS=1 node build/build.mjs
// the test makes its account from an invitation of `passreachd
// --test-control` and needs PR_MOCK_URL and PR_MOCK_SERVER_ID (as real.spec.ts).

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import process from "node:process";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { CHROMIUM_BUILD, FIREFOX_BUILD, send, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const SITE = "https://passkey.test";
/** Longer than motion.guard: the warning ignores answers that come sooner. */
const GUARD_MS = 700;

const DEMO = `<!doctype html><html><head><meta charset="utf-8"><title>WebAuthn demo</title></head><body>
<button id="reg">Register</button><button id="login">Sign in</button><pre id="out"></pre>
<script>
const enc = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
window.demo = {
  async register() {
    const c = await navigator.credentials.create({ publicKey: {
      rp: { name: "Passkey Demo" }, user: { id: new Uint8Array([1, 2, 3, 4]), name: "ada@passkey.test", displayName: "Ada" },
      challenge: new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]), pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: "preferred" } } });
    return { id: c.id, type: c.type, isPkc: c instanceof PublicKeyCredential, clientData: new TextDecoder().decode(c.response.clientDataJSON),
      alg: c.response.getPublicKeyAlgorithm(), spki: c.response.getPublicKey() === null ? 0 : c.response.getPublicKey().byteLength,
      att: c.response.attestationObject.byteLength };
  },
  async login(id) {
    const c = await navigator.credentials.get({ publicKey: { challenge: new Uint8Array([1, 1, 2, 3, 5, 8]), rpId: "passkey.test",
      allowCredentials: id ? [{ type: "public-key", id: Uint8Array.from(atob(id.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0)) }] : [] } });
    return { id: c.id, clientData: new TextDecoder().decode(c.response.clientDataJSON), sig: c.response.signature.byteLength,
      user: enc(c.response.userHandle), auth: c.response.authenticatorData.byteLength };
  },
};
</script></body></html>`;

const MOCK = process.env["PR_MOCK_URL"] ?? "";
const SERVER_ID = process.env["PR_MOCK_SERVER_ID"] ?? "";

function b32(bytes: Uint8Array): string {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += A[(acc >> bits) & 31] ?? "";
    }
  }
  if (bits > 0) out += A[(acc << (5 - bits)) & 31] ?? "";
  return out;
}

/**
 * An unlocked vault without items. The fake client switches by demo.reset;
 * the REAL client ignores the scenario and stays at "noAccount", where every
 * passkey call goes straight to the browser (no dialog). There the test makes
 * an account from an invitation of `passreachd --test-control`.
 */
async function unlockedVault(d: ExtDriver): Promise<void> {
  await d.open("vault.html");
  const state = (await send(d, "app.state", {})) as { ok: boolean; value?: { demo?: boolean } };
  if (state.value?.demo !== false) {
    await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
    return;
  }
  test.skip(MOCK === "" || SERVER_ID === "", "real client: needs PR_MOCK_URL and PR_MOCK_SERVER_ID (passreachd --test-control)");
  const token = randomBytes(32);
  const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, { method: "POST", headers: { "PassReach-Mock-Control": "1" } });
  expect(r.ok, await r.text()).toBe(true);
  const link = `passreach:invite?u=${encodeURIComponent(MOCK)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;
  await d.open("setup.html");
  expect(await send(d, "setup.invite", { link })).toMatchObject({ ok: true });
  const kit = await send(d, "setup.create", { link, password: "passkey spec master password" });
  expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
  await send(d, "setup.kitStored", {});
  await d.open("vault.html");
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "unlocked" } } });
}

function devHosts(build = CHROMIUM_BUILD): boolean {
  try {
    const m = JSON.parse(readFileSync(join(build, "manifest.json"), "utf8")) as { host_permissions?: string[] };
    return m.host_permissions?.includes("https://*/*") === true;
  } catch {
    return false;
  }
}

/** The dialog window the background opens for the ceremony. */
async function dialog(page: Page): Promise<Page> {
  const ctx = page.context();
  const found = ctx.pages().find((p) => p.url().includes("/passkey.html"));
  const p = found ?? (await ctx.waitForEvent("page", { predicate: (q) => q.url().includes("/passkey.html"), timeout: 10000 }));
  await p.waitForFunction(() => document.body.dataset["ready"] === "passkey", null, { timeout: 10000 });
  return p;
}

/** Clicks a dialog button; the window closes itself right after, so the click may see it go. */
async function press(p: Page, selector: string): Promise<void> {
  await p.locator(selector).last().click().catch((e: unknown) => {
    if (!p.isClosed()) throw e;
  });
}

test("create and get on a demo page through the PassReach dialog", async ({ driver: d, extBrowser }) => {
  test.skip(extBrowser !== "chromium" || !devHosts(), "Chromium build with PR_DEV_HOSTS=1 only");
  const page = d.page;
  if (page === undefined) throw new Error("no page");
  await unlockedVault(d);
  await page.context().route(`${SITE}/**`, (route) => route.fulfill({ status: 200, contentType: "text/html", body: DEMO }));
  // The background registers the bridge at start; give it a moment.
  await expect.poll(async () => {
    const page2 = page;
    await page2.goto(`${SITE}/`);
    return page2.evaluate(() => navigator.credentials.create.toString().includes("[native code]"));
  }, { timeout: 10000 }).toBe(false);

  // Registration: the dialog offers "Save in PassReach".
  const registered = page.evaluate(() => (window as unknown as { demo: { register(): Promise<Record<string, unknown>> } }).demo.register());
  const dlg = await dialog(page);
  await expect(dlg.getByTestId("passkey-rp")).toHaveText("passkey.test");
  await press(dlg, ".pr-button--filled");
  const reg = await registered;
  expect(reg).toMatchObject({ type: "public-key", isPkc: true, alg: -7 });
  // The fake client's key is no valid COSE key (getPublicKey() is null); the real one gives 91 bytes of SPKI.
  expect([0, 91]).toContain(reg["spki"]);
  expect(JSON.parse(String(reg["clientData"]))).toEqual({ type: "webauthn.create", challenge: "CQgHBgUEAwI", origin: SITE, crossOrigin: false });
  // CBOR head (21 bytes) and at least the 37 bytes of authenticator data.
  expect(Number(reg["att"])).toBeGreaterThan(57);

  // Sign-in with the stored passkey.
  const signedIn = page.evaluate((id) => (window as unknown as { demo: { login(id: string): Promise<Record<string, unknown>> } }).demo.login(id), String(reg["id"]));
  const dlg2 = await dialog(page);
  await expect(dlg2.locator("input[type=radio]")).toHaveCount(1);
  await press(dlg2, ".pr-button--filled");
  const login = await signedIn;
  expect(login["id"]).toBe(reg["id"]);
  expect(login["user"]).toBe("AQIDBA");
  expect(JSON.parse(String(login["clientData"]))).toMatchObject({ type: "webauthn.get", origin: SITE });
  expect(Number(login["sig"])).toBeGreaterThan(0);

  // A second registration for the same account: the dialog offers the
  // existing login (same account name, preselected) instead of a new item.
  const again = page.evaluate(() => (window as unknown as { demo: { register(): Promise<Record<string, unknown>> } }).demo.register());
  const dlgAgain = await dialog(page);
  await expect(dlgAgain.locator("input[name=target]")).toHaveCount(2);
  await expect(dlgAgain.locator("input[name=target]").nth(1)).toBeChecked();
  // The dialog meets the same accessibility bar as the other views (axe.spec.ts).
  const axe = await new AxeBuilder({ page: dlgAgain }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(axe.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`)).toEqual([]);
  await dlgAgain.locator(".pr-button--filled").click();
  // That login has a passkey for this account: the warning comes first
  // (SCR-17) and meets the accessibility bar as well.
  await expect(dlgAgain.getByTestId("passkey-replace")).toBeVisible();
  const axeWarning = await new AxeBuilder({ page: dlgAgain }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(axeWarning.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`)).toEqual([]);
  await dlgAgain.waitForTimeout(GUARD_MS);
  await press(dlgAgain, "[data-testid=passkey-replace-confirm]");
  const reg2 = await again;
  expect(reg2["type"]).toBe("public-key");
  // The steps below use the new credential; the first one is gone.
  const current = String(reg2["id"]);

  // Cancel: the page gets NotAllowedError.
  const cancelled = page.evaluate((id) => (window as unknown as { demo: { login(id: string): Promise<unknown> } }).demo.login(id).then(() => "ok", (e: unknown) => (e as DOMException).name), current);
  const dlg3 = await dialog(page);
  await press(dlg3, ".pr-button--quiet");
  expect(await cancelled).toBe("NotAllowedError");

  // The page aborts its call (AbortSignal): the dialog closes, the page gets the reason.
  const aborted = page.evaluate(async (id) => {
    const ac = new AbortController();
    const raw = Uint8Array.from(atob(id.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0));
    const p = navigator.credentials.get({ publicKey: { challenge: new Uint8Array([4, 4]), allowCredentials: [{ type: "public-key", id: raw }] }, signal: ac.signal });
    await new Promise((ok) => setTimeout(ok, 1500));
    ac.abort();
    return p.then(() => "ok", (e: unknown) => (e as DOMException).name);
  }, current);
  const dlg4 = await dialog(page);
  const closed = dlg4.waitForEvent("close", { timeout: 10000 });
  expect(await aborted).toBe("AbortError");
  await closed;

  // Settings → "Leave passkeys to the browser": the bridge is gone on the next load.
  // (A fresh tab for the vault page: Chromium keeps a web page's tab from opening extension pages.)
  const vault = await page.context().newPage();
  await vault.goto(`${d.base}/vault.html`);
  const set = (on: boolean) => vault.evaluate((v) => (globalThis as unknown as { chrome: { runtime: { sendMessage(m: unknown): Promise<unknown> } } }).chrome.runtime.sendMessage({ v: 1, kind: "passkeys.set", params: { on: v } }), on);
  expect(await set(false)).toEqual({ ok: true, value: { on: false, granted: true } });
  await page.goto(`${SITE}/`);
  expect(await page.evaluate(() => navigator.credentials.create.toString().includes("[native code]"))).toBe(true);
  expect(await set(true)).toEqual({ ok: true, value: { on: true, granted: true } });
});

// Attack pages (E-09; Cure53 BWN-14-003/004/005): none of them reaches the
// PassReach dialog; each call goes to the browser, which refuses it.
test("attack pages get the browser, never the PassReach dialog", async ({ driver: d, extBrowser }) => {
  test.skip(extBrowser !== "chromium" || !devHosts(), "Chromium build with PR_DEV_HOSTS=1 only");
  const page = d.page;
  if (page === undefined) throw new Error("no page");
  await unlockedVault(d);
  const pages: Record<string, { headers?: Record<string, string>; body: string }> = {
    // 003: the page's own Permissions-Policy forbids WebAuthn.
    "/policy": { headers: { "Permissions-Policy": "publickey-credentials-create=(), publickey-credentials-get=()" }, body: DEMO },
    // 005: a sandboxed document has an opaque origin.
    "/sandboxed": { headers: { "Content-Security-Policy": "sandbox allow-scripts" }, body: DEMO },
    // 004: an rpId that is not this site's (a suffix match without a label boundary, and a public suffix).
    "/rp": { body: DEMO },
  };
  await page.context().route(`${SITE}/**`, (route) => {
    const p = pages[new URL(route.request().url()).pathname] ?? { body: DEMO };
    return route.fulfill({ status: 200, contentType: "text/html", headers: p.headers ?? {}, body: p.body });
  });
  let dialogs = 0;
  page.context().on("page", (p) => {
    if (p.url().includes("/passkey.html")) dialogs += 1;
  });
  const call = (rpId: string | null) =>
    page.evaluate(async (rp) => {
      const pk: PublicKeyCredentialCreationOptions = {
        rp: rp === null ? { name: "x" } : { name: "x", id: rp }, user: { id: new Uint8Array([1]), name: "u", displayName: "u" },
        challenge: new Uint8Array([1, 2, 3, 4]), pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      };
      const ac = new AbortController();
      setTimeout(() => { ac.abort(); }, 3000);
      try {
        await navigator.credentials.create({ publicKey: pk, signal: ac.signal });
        return "created";
      } catch (e) {
        return (e as DOMException).name;
      }
    }, rpId);

  // The wrapper is present on ordinary pages (so the checks below are real).
  await expect.poll(async () => {
    await page.goto(`${SITE}/rp`);
    return page.evaluate(() => navigator.credentials.create.toString().includes("[native code]"));
  }, { timeout: 10000 }).toBe(false);
  await page.goto(`${SITE}/policy`);
  expect(await call(null)).not.toBe("created");
  await page.goto(`${SITE}/sandboxed`);
  expect(await page.evaluate(() => navigator.credentials.create.toString().includes("[native code]"))).toBe(true);
  await page.goto(`${SITE}/rp`);
  expect(await call("key.test")).not.toBe("created");
  expect(await call("test")).not.toBe("created");
  expect(dialogs).toBe(0);
});

// --- Replacing a stored passkey (SCR-17), in both browsers ----------------------

/** The demo site in its own tab and the dialog window, in either browser. */
interface Bench {
  /** Calls register() on the demo page and leaves it running. */
  register(): Promise<void>;
  /** What the running register() came to: the credential id or the error's name. */
  registered(): Promise<string>;
  /** Waits for the dialog and for `selector` in it. */
  dialog(selector: string): Promise<void>;
  /** Text of the dialog. */
  text(): Promise<string>;
  /** Presses the dialog's element `selector`. */
  press(selector: string): Promise<void>;
  /** Presses `first` and, as soon as it shows, `second`: a double click. */
  pressTwice(first: string, second: string): Promise<void>;
  /** Sends a request from the extension's own page. */
  ask(kind: string, params: Record<string, unknown>): Promise<unknown>;
  close(): Promise<void>;
}

interface DemoWindow {
  demo: { register(): Promise<{ id: string }> };
  outcome?: Promise<string>;
}

function startRegister(): void {
  const w = window as unknown as DemoWindow;
  w.outcome = w.demo.register().then((c) => c.id, (e: unknown) => (e as DOMException).name);
}

function registerOnClick(): void {
  document.getElementById("reg")?.addEventListener("click", () => {
    const w = window as unknown as DemoWindow;
    w.outcome = w.demo.register().then((c) => c.id, (e: unknown) => (e as DOMException).name);
  }, { once: true });
}

async function clickTwice([first, second]: string[]): Promise<void> {
  document.querySelector<HTMLElement>(first ?? "")?.click();
  for (;;) {
    const next = document.querySelector<HTMLElement>(second ?? "");
    if (next !== null) {
      next.click();
      return;
    }
    await new Promise((ok) => setTimeout(ok, 0));
  }
}

async function chromiumBench(d: ExtDriver): Promise<Bench> {
  const own = d.page;
  if (own === undefined) throw new Error("no page");
  const context = own.context();
  await context.route(`${SITE}/**`, (route) => route.fulfill({ status: 200, contentType: "text/html", body: DEMO }));
  const site = await context.newPage();
  await expect.poll(async () => {
    await site.goto(`${SITE}/`);
    return site.evaluate(() => navigator.credentials.create.toString().includes("[native code]"));
  }, { timeout: 10000 }).toBe(false);
  let dlg: Page | undefined;
  const open = () => {
    if (dlg === undefined) throw new Error("no dialog");
    return dlg;
  };
  return {
    register: () => site.evaluate(startRegister),
    registered: () => site.evaluate(() => (window as unknown as DemoWindow).outcome ?? ""),
    async dialog(selector) {
      if (dlg === undefined || dlg.isClosed()) dlg = await dialog(site);
      await dlg.locator(selector).first().waitFor({ timeout: 10000 });
    },
    text: () => open().evaluate(() => document.body.innerText),
    press: (selector) => press(open(), selector),
    pressTwice: (first, second) => open().evaluate(clickTwice, [first, second]),
    ask: async (kind, params) => (await send(d, kind, params)).value,
    close: () => site.close(),
  };
}

async function firefoxBench(d: ExtDriver): Promise<Bench> {
  const m = d.marionette;
  if (m === undefined) throw new Error("no Marionette");
  // Firefox gets the site from a real https server with a throwaway certificate.
  const dir = mkdtempSync(join(tmpdir(), "pr-passkey-tls-"));
  const files = { key: join(dir, "key.pem"), cert: join(dir, "cert.pem") };
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=passkey.test", "-addext", "subjectAltName=DNS:passkey.test", "-keyout", files.key, "-out", files.cert], { stdio: "ignore" });
  const server = createServer({ key: readFileSync(files.key), cert: readFileSync(files.cert) }, (_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(DEMO);
  });
  rmSync(dir, { recursive: true, force: true });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const address = server.address();
  const url = `${SITE}:${String(typeof address === "object" && address !== null ? address.port : 0)}/`;

  const own = (await m.command("WebDriver:GetWindowHandle")) as string;
  const site = ((await m.command("WebDriver:NewWindow", { type: "tab", focus: true })) as { handle: string }).handle;
  const to = (handle: string) => m.command("WebDriver:SwitchToWindow", { handle });
  await to(site);
  await expect.poll(async () => {
    await m.command("WebDriver:Navigate", { url });
    return d.evaluate(() => navigator.credentials.create.toString().includes("[native code]"), null);
  }, { timeout: 10000 }).toBe(false);
  let dlg = "";
  return {
    async register() {
      await to(site);
      // Only a call after a user gesture reaches PassReach (ADR 0718), so it
      // hangs on a real click here; in Chromium evaluate counts as one.
      await d.evaluate(registerOnClick, null);
      const button = (await m.command("WebDriver:FindElement", { using: "css selector", value: "#reg" })) as Record<string, string>;
      await m.command("WebDriver:ElementClick", { id: Object.values(button)[0] ?? "" });
    },
    async registered() {
      await to(site);
      return d.evaluate(() => (window as unknown as DemoWindow).outcome ?? "", null);
    },
    async dialog(selector) {
      await expect.poll(async () => {
        const handles = (await m.command("WebDriver:GetWindowHandles")) as string[];
        for (const h of handles.filter((x) => x !== own && x !== site)) {
          await to(h).catch(() => undefined);
          const found = await d.evaluate((s) => location.pathname === "/passkey.html" && document.body.dataset["ready"] === "passkey" && document.querySelector(s) !== null, selector).catch(() => false);
          if (found) {
            dlg = h;
            return true;
          }
        }
        return false;
      }, { timeout: 15000 }).toBe(true);
    },
    async text() {
      await to(dlg);
      return d.evaluate(() => document.body.innerText, null);
    },
    async press(selector) {
      await to(dlg);
      // The answer may close the window before the script returns.
      await d.evaluate((s) => {
        const el = Array.from(document.querySelectorAll<HTMLElement>(s)).at(-1);
        if (el === undefined) throw new Error(`nothing to press: ${s}`);
        setTimeout(() => {
          el.click();
        }, 0);
      }, selector);
    },
    async pressTwice(first, second) {
      await to(dlg);
      await d.evaluate(clickTwice, [first, second]);
    },
    async ask(kind, params) {
      await to(own);
      return (await send(d, kind, params)).value;
    },
    async close() {
      server.closeAllConnections();
      await new Promise<void>((ok) => server.close(() => { ok(); }));
      await to(own);
    },
  };
}

test("a second passkey for the same account: warned, kept, saved as new, replaced", async ({ driver: d, extBrowser }) => {
  test.skip(!devHosts(extBrowser === "chromium" ? CHROMIUM_BUILD : FIREFOX_BUILD), "build with PR_DEV_HOSTS=1 only");
  // Five ceremonies, each with a new window: about 25 s in Firefox on a busy machine.
  test.setTimeout(90_000);
  await unlockedVault(d);
  const b = extBrowser === "chromium" ? await chromiumBench(d) : await firefoxBench(d);
  /** Item id → credential ids, of every login with a passkey for the site. */
  const stored = async (): Promise<Record<string, string[]>> => {
    const list = (await b.ask("vault.list", { filter: { view: "passkeys", sort: "name" } })) as { id: string; name: string }[];
    const out: Record<string, string[]> = {};
    for (const s of list.filter((x) => x.name === "Passkey Demo")) {
      const v = (await b.ask("vault.get", { id: s.id })) as { item: { passkeys: { credentialId: string }[] } };
      out[s.id] = v.item.passkeys.map((p) => p.credentialId);
    }
    return out;
  };
  const SAVE = ".pr-button--filled";
  const WARNING = "[data-testid=passkey-replace]";
  /** Registers again up to the warning: the login with the same account name is preselected. */
  const upToWarning = async () => {
    await b.register();
    await b.dialog("input[name=target]");
    await b.press(SAVE);
    await b.dialog(WARNING);
  };
  try {
    await b.register();
    await b.dialog(SAVE);
    await b.press(SAVE);
    const first = await b.registered();
    const before = await stored();
    expect(Object.values(before)).toEqual([[first]]);
    const login = Object.keys(before)[0] ?? "";

    // The warning names the login and the account; a double click on "Save"
    // does not answer it; cancelling keeps the old passkey.
    await b.register();
    await b.dialog("input[name=target]");
    await b.pressTwice(SAVE, "[data-testid=passkey-replace-confirm]");
    await b.dialog(WARNING);
    expect(await stored()).toEqual(before);
    const text = await b.text();
    expect(text).toContain("Passkey Demo");
    expect(text).toContain("ada@passkey.test");
    await b.press("[data-testid=passkey-replace-cancel]");
    expect(await b.registered()).toBe("NotAllowedError");
    expect(await stored()).toEqual(before);

    // Back leads to the choice again; nothing is saved by it.
    await upToWarning();
    await b.press("[data-testid=passkey-replace-back]");
    await b.dialog("input[name=target]");
    expect(await stored()).toEqual(before);
    await b.press(SAVE);
    await b.dialog(WARNING);

    // As a new login: both passkeys stay.
    await new Promise((ok) => setTimeout(ok, GUARD_MS));
    await b.press("[data-testid=passkey-replace-new]");
    const second = await b.registered();
    const both = await stored();
    expect(both[login]).toEqual([first]);
    expect(Object.values(both).flat().sort()).toEqual([first, second].sort());

    // Replace: only after its own button, and only in the chosen login.
    await upToWarning();
    await new Promise((ok) => setTimeout(ok, GUARD_MS));
    await b.press("[data-testid=passkey-replace-confirm]");
    const third = await b.registered();
    const after = Object.values(await stored()).flat();
    expect(after).toHaveLength(2);
    expect(after).toContain(third);
    expect(after.filter((id) => id === first || id === second)).toHaveLength(1);
  } finally {
    await b.close();
  }
});
