// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// One driver interface over both browsers with the built extension loaded
// (ADR 0604): Chromium through Playwright (--load-extension), Firefox
// through Marionette with the add-on installed temporarily. A driver has
// one tab, which it navigates between the extension's pages.

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, type BrowserContext, type Page, type Worker } from "@playwright/test";
import { terminateFirefoxBackground } from "./launch";
import { Marionette } from "./marionette";

const here = dirname(fileURLToPath(import.meta.url));
export const CHROMIUM_BUILD = resolve(here, "../../../../target/extension-chromium");
export const FIREFOX_BUILD = resolve(here, "../../dist");

/**
 * Whether the build may read and fill the test sites (PR_DEV_HOSTS=1).
 * `just ext-test` runs the specs that need it on such a build first, with
 * PR_EXPECT_DEV_HOSTS=1, so that they cannot be skipped there unnoticed.
 */
export function devHosts(browser: "chromium" | "firefox"): boolean {
  const manifest = join(browser === "chromium" ? CHROMIUM_BUILD : FIREFOX_BUILD, "manifest.json");
  const m = JSON.parse(readFileSync(manifest, "utf8")) as { host_permissions?: string[] };
  const has = m.host_permissions?.includes("https://*/*") === true;
  if (!has && process.env["PR_EXPECT_DEV_HOSTS"] === "1") throw new Error(`${manifest}: not a build with PR_DEV_HOSTS=1`);
  return has;
}
const MAC_FIREFOX = resolve(here, "../../../../target/playwright-firefox-macos/firefox");
const GECKO_ID = "passreach@passreach";
const FIREFOX_UUID = "5e3a1c2b-0d4f-4b6e-9a7c-2f1e8d3c4b5a";

export type BrowserName = "chromium" | "firefox";
export type Locale = "de-DE" | "en-US";
export type Scheme = "dark" | "light";

export interface Size {
  width: number;
  height: number;
}

export interface ExtDriver {
  readonly name: BrowserName;
  /** chrome-extension://<id> or moz-extension://<uuid> */
  readonly base: string;
  /** Chromium only: the Playwright page, for tools that need one (axe). */
  readonly page?: Page;
  /** Firefox only: the connection, for tests that need more than one tab. */
  readonly marionette?: Marionette;
  /** Loads an extension page (path with query and hash) in the driver's tab. */
  open(path: string, size?: Size): Promise<void>;
  /** Runs `fn(arg)` in the page and returns its (JSON) result. */
  evaluate<A, T>(fn: (arg: A) => T | Promise<T>, arg: A): Promise<T>;
  /** Presses keys in order; "Alt+p" and "Shift+Enter" are chords. */
  press(...keys: string[]): Promise<void>;
  /** The viewport, or with `element` only that element (the popup's body). */
  screenshot(file: string, element?: string): Promise<void>;
  /** Stops the background as the browser does when it is idle (Chromium) or as about:debugging does (Firefox). */
  stopBackground(): Promise<void>;
  /** Ends every process of this browser at once (SIGKILL), like a crash. */
  kill(): Promise<void>;
  close(): Promise<void>;
}

export interface LaunchOptions {
  locale: Locale;
  scheme: Scheme;
  /** Firefox: Marionette port; its remote debugging server listens 1000 above it. */
  port: number;
  /**
   * An existing profile directory to reuse (a browser restart); the caller
   * removes it. Firefox reinstalls the temporary add-on on each launch and
   * keeps its storage and UUID across that (prefs below).
   */
  profile?: string;
  /** Host names that resolve to 127.0.0.1 in this browser, whose certificates it accepts (sites.ts). */
  sites?: readonly string[];
  /**
   * The person at this browser says yes when the extension asks for access
   * to these origin patterns (Firefox: to any). No test can click the
   * browser's own prompt; the extension still has to ask, from a real click.
   */
  allow?: readonly string[];
}

/** Sends one request from the current page, as the page itself would. */
export async function send(d: ExtDriver, kind: string, params: Record<string, unknown>): Promise<{ ok: boolean; value?: unknown; failure?: { code: string } }> {
  return d.evaluate(
    async ({ kind, params }) => {
      const g = globalThis as unknown as { browser?: { runtime: { sendMessage(m: unknown): Promise<unknown> } }; chrome?: { runtime: { sendMessage(m: unknown): Promise<unknown> } } };
      const api = g.browser ?? g.chrome;
      if (api === undefined) throw new Error("no extension API");
      return (await api.runtime.sendMessage({ v: 1, kind, params })) as { ok: boolean };
    },
    { kind, params },
  );
}

/** Chromium: the service worker of the extension. */
function worker(d: ExtDriver): Worker {
  const found = d.page?.context().serviceWorkers().find((w) => w.url().startsWith(d.base));
  if (found === undefined) throw new Error("no service worker");
  return found;
}

/** Moves the wall clock of the running background, as a sleep of the machine does. */
export async function jump(d: ExtDriver, ms: number): Promise<void> {
  if (d.page !== undefined) {
    await worker(d).evaluate((by) => {
      const now = Date.now;
      Date.now = () => now() + by;
    }, ms);
    return;
  }
  await d.evaluate(async (by) => {
    const { runtime } = (globalThis as unknown as { browser: { runtime: { getBackgroundPage(): Promise<{ Date: DateConstructor }> } } }).browser;
    const date = (await runtime.getBackgroundPage()).Date;
    const now = date.now;
    date.now = () => now() + by;
  }, ms);
}

/**
 * The background's event stream stays silent from its next start on: what a
 * page then shows did not come from there. Not across a load of the page
 * (Firefox takes the replaced function from it).
 */
export async function silenceEvents(d: ExtDriver): Promise<void> {
  if (d.page !== undefined) {
    await worker(d).evaluate(() => {
      const real = globalThis.fetch;
      globalThis.fetch = (url, init) => {
        if (!(url as string).endsWith("/v1/events")) return real(url, init);
        (globalThis as { eventsAsked?: number }).eventsAsked = 1;
        return new Promise<Response>(() => undefined);
      };
    });
    return;
  }
  await d.evaluate(async () => {
    const { runtime } = (globalThis as unknown as { browser: { runtime: { getBackgroundPage(): Promise<{ fetch: typeof fetch; eventsAsked?: number }> } } }).browser;
    const g = await runtime.getBackgroundPage();
    const real = g.fetch.bind(g);
    g.fetch = (url, init) => {
      if (!(url as string).endsWith("/v1/events")) return real(url, init);
      g.eventsAsked = 1;
      return new Promise<Response>(() => undefined);
    };
  }, null);
}

/** Whether the background waits on the silent stream of `silenceEvents`. */
export async function eventsAsked(d: ExtDriver): Promise<boolean> {
  if (d.page !== undefined) return worker(d).evaluate(() => (globalThis as { eventsAsked?: number }).eventsAsked === 1);
  return d.evaluate(async () => {
    const { runtime } = (globalThis as unknown as { browser: { runtime: { getBackgroundPage(): Promise<{ eventsAsked?: number }> } } }).browser;
    return (await runtime.getBackgroundPage()).eventsAsked === 1;
  }, null);
}

/** Clicks the first element matching `selector` (and containing `text`, if given). */
export async function click(d: ExtDriver, selector: string, text?: string): Promise<void> {
  const found = await d.evaluate(
    ({ selector, text }) => {
      const el = Array.from(document.querySelectorAll<HTMLElement>(selector)).find((e) => text === undefined || e.innerText.includes(text));
      el?.click();
      return el !== undefined;
    },
    { selector, text },
  );
  if (!found) throw new Error(`nothing to click: ${selector} ${text ?? ""}`);
}

/** Types into an input as the user would (value plus an input event). */
export async function fill(d: ExtDriver, selector: string, value: string): Promise<void> {
  const found = await d.evaluate(
    ({ selector, value }) => {
      const el = document.querySelector<HTMLInputElement>(selector);
      if (el === null) return false;
      el.focus();
      el.value = value;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    },
    { selector, value },
  );
  if (!found) throw new Error(`no input: ${selector}`);
}

/**
 * Reloads the page and waits for the new document. The call returns before
 * the old one is gone: without the mark, a wait after it can still be met by
 * the old document, and the next step then fails in the middle of the change.
 */
export async function reloadPage(d: ExtDriver): Promise<void> {
  await d
    .evaluate(() => {
      (globalThis as { oldDocument?: boolean }).oldDocument = true;
      location.reload();
    }, null)
    .catch(() => undefined);
  await waitFor(d, () => !("oldDocument" in globalThis) && document.readyState === "complete", null, 30000);
}

/** Waits until `fn` returns true in the page. */
export async function waitFor<A>(d: ExtDriver, fn: (arg: A) => boolean, arg: A, timeoutMs = 15000): Promise<void> {
  const until = Date.now() + timeoutMs;
  while (!(await d.evaluate(fn, arg).catch(() => false))) {
    if (Date.now() > until) {
      const where = await d.evaluate(() => `${location.href} ready=${document.body.dataset["ready"] ?? ""} text=${document.body.innerText.slice(0, 200)}`, null).catch((e: unknown) => String(e));
      throw new Error(`condition not met in time: ${fn.toString().slice(0, 120)} at ${where}`);
    }
    await new Promise((ok) => setTimeout(ok, 25));
  }
}

/** Waits until the page says it is ready (body[data-ready]) and returns what it is ready with. */
export async function waitReady(d: ExtDriver, timeoutMs = 15000): Promise<string> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const ready = await d.evaluate(() => document.body.dataset["ready"] ?? "", null).catch(() => "");
    if (ready !== "") return ready;
    if (Date.now() > until) {
      const where = await d.evaluate(() => `${location.href} text=${document.body.innerText.slice(0, 200)}`, null).catch((e: unknown) => String(e));
      throw new Error(`page not ready in time: ${where}`);
    }
    await new Promise((ok) => setTimeout(ok, 25));
  }
}

/** A real click of the pointer, which counts as the user's for the browser, on the first `selector` that contains `text`. */
export async function userClick(d: ExtDriver, text: string, selector = "button"): Promise<void> {
  if (d.page !== undefined) {
    await d.page.locator(selector, { hasText: text }).first().click({ timeout: 15_000 });
    return;
  }
  const m = d.marionette;
  if (m === undefined) throw new Error("no driver");
  for (let i = 0; ; i++) {
    try {
      const id = Object.values((await m.command("WebDriver:FindElement", { using: "xpath", value: `//${selector}[contains(., ${JSON.stringify(text)})]` })) as Record<string, string>)[0];
      await m.command("WebDriver:ElementClick", { id });
      return;
    } catch (e) {
      if (i > 40) throw e;
      await new Promise((ok) => setTimeout(ok, 250));
    }
  }
}

export async function launch(name: BrowserName, o: LaunchOptions): Promise<ExtDriver> {
  return name === "chromium" ? launchChromium(o) : launchFirefox(o);
}

/** SIGKILL for every process whose command line names `profile` (given or resolved: TMPDIR may be relative), and their descendants. */
async function killTree(profile: string): Promise<void> {
  const rows = execFileSync("ps", ["-A", "-o", "pid=,ppid=,command="], { encoding: "utf8", maxBuffer: 1 << 26 })
    .split("\n")
    .map((l) => /^\s*(\d+)\s+(\d+)\s+(.*)$/.exec(l))
    .filter((m) => m !== null)
    .map((m) => ({ pid: Number(m[1]), ppid: Number(m[2]), command: m[3] ?? "" }));
  const tree = new Set(rows.filter((r) => [profile, resolve(profile)].some((p) => r.command.includes(p))).map((r) => r.pid));
  if (tree.size === 0) throw new Error(`no browser process names ${profile}`);
  for (let before = -1; before !== tree.size; ) {
    before = tree.size;
    for (const r of rows) if (tree.has(r.ppid)) tree.add(r.pid);
  }
  const signal = (pid: number, s: "SIGKILL" | 0) => {
    try {
      return process.kill(pid, s);
    } catch {
      return false; // already gone
    }
  };
  for (const pid of tree) signal(pid, "SIGKILL");
  const until = Date.now() + 5000;
  while ([...tree].some((pid) => signal(pid, 0))) {
    if (Date.now() > until) throw new Error("the browser survived SIGKILL");
    await new Promise((ok) => setTimeout(ok, 25));
  }
}

// --- Chromium --------------------------------------------------------------------

/**
 * Chromium asks no second time for an access it has granted before: the
 * profile says so for `origins`. The access itself stays off until the
 * extension requests it.
 */
function grantOnRequest(profile: string, origins: readonly string[]): void {
  // The id of an unpacked extension: its path, hashed, in the letters a to p.
  const id = createHash("sha256").update(CHROMIUM_BUILD).digest("hex").slice(0, 32).replace(/./g, (c) => String.fromCharCode(97 + parseInt(c, 16)));
  mkdirSync(join(profile, "Default"), { recursive: true });
  const granted = { api: [], explicit_host: origins, manifest_permissions: [], scriptable_host: [] };
  writeFileSync(join(profile, "Default", "Preferences"), JSON.stringify({ extensions: { settings: { [id]: { runtime_granted_permissions: granted } } } }));
}

async function launchChromium(o: LaunchOptions): Promise<ExtDriver> {
  const keep = o.profile !== undefined;
  const profile = o.profile ?? mkdtempSync(join(tmpdir(), "pr-e00-chromium-"));
  if (o.allow !== undefined && !keep) grantOnRequest(profile, o.allow);
  const context: BrowserContext = await chromium.launchPersistentContext(profile, {
    headless: true,
    // The bundled Chromium ("chromium" channel) runs extensions headless.
    channel: "chromium",
    locale: o.locale,
    colorScheme: o.scheme,
    viewport: { width: 1280, height: 800 },
    args: [`--disable-extensions-except=${CHROMIUM_BUILD}`, `--load-extension=${CHROMIUM_BUILD}`, `--lang=${o.locale}`, ...(o.sites === undefined ? [] : [`--host-resolver-rules=${o.sites.map((h) => `MAP ${h} 127.0.0.1`).join(", ")}`, "--ignore-certificate-errors"])],
    // On Linux Chromium asks the desktop's org.freedesktop.ScreenSaver on the
    // session bus whether the screen is locked; on a machine whose desktop is
    // locked (the build machine) chrome.idle says "locked" and the extension
    // rightly locks the vault (I-01) a few seconds into every test. The test
    // browser gets no session bus, so it sees the screen of its own
    // (headless) session, never the host's.
    ...(process.platform === "linux" ? { env: { ...process.env, DBUS_SESSION_BUS_ADDRESS: "disabled:" } } : {}),
  });
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  const base = /^chrome-extension:\/\/[a-p]{32}/.exec(worker.url())?.[0];
  if (base === undefined) throw new Error(`unexpected worker URL ${worker.url()}`);
  const page: Page = await context.newPage();
  return {
    name: "chromium",
    base,
    page,
    async open(path, size) {
      if (size !== undefined) await page.setViewportSize(size);
      const same = page.url().split("#")[0] === `${base}/${path}`.split("#")[0];
      await page.goto(`${base}/${path}`);
      // A change of the hash alone keeps the document: load it afresh.
      if (same) await page.reload();
    },
    evaluate: (fn, arg) => page.evaluate(fn as (a: unknown) => unknown, arg as unknown) as never,
    async press(...keys) {
      for (const k of keys) await page.keyboard.press(k.replace(/^Alt\+(.)$/, (_m, c: string) => `Alt+Key${c.toUpperCase()}`));
    },
    async screenshot(file, element) {
      if (element === undefined) await page.screenshot({ path: file });
      else await page.locator(element).first().screenshot({ path: file });
    },
    async stopBackground() {
      // The DevTools protocol reports every service worker version and its
      // running status; stopping ours is what Chromium does to an idle one.
      const cdp = await context.newCDPSession(page);
      const versions = new Map<string, { scriptURL: string; runningStatus: string }>();
      let changed: () => void = () => undefined;
      cdp.on("ServiceWorker.workerVersionUpdated", (e: { versions: { versionId: string; scriptURL: string; runningStatus: string }[] }) => {
        for (const v of e.versions) versions.set(v.versionId, v);
        changed();
      });
      const until = async (pred: () => boolean) => {
        const deadline = Date.now() + 10000;
        while (!pred()) {
          if (Date.now() > deadline) throw new Error(`service worker state: ${JSON.stringify([...versions.values()])}`);
          await new Promise<void>((ok) => {
            changed = ok;
            setTimeout(ok, 50);
          });
        }
      };
      await cdp.send("ServiceWorker.enable");
      const ours = () => [...versions.entries()].find(([, v]) => v.scriptURL.startsWith(base) && v.runningStatus === "running");
      await until(() => ours() !== undefined);
      const id = ours()?.[0] ?? "";
      await cdp.send("ServiceWorker.stopWorker", { versionId: id });
      await until(() => versions.get(id)?.runningStatus === "stopped");
      await cdp.send("ServiceWorker.disable");
      await cdp.detach();
    },
    async kill() {
      await killTree(profile);
      await context.close().catch(() => undefined);
    },
    async close() {
      await context.close();
      if (!keep) rmSync(profile, { recursive: true, force: true });
    },
  };
}

// --- Firefox ---------------------------------------------------------------------

const KEYS: Record<string, string> = {
  ArrowDown: "",
  ArrowUp: "",
  Enter: "",
  Escape: "",
  Shift: "",
  Alt: "",
  Tab: "",
};

function firefoxPrefs(o: LaunchOptions): Record<string, string | number | boolean> {
  return {
    "marionette.port": o.port,
    // The demo site of the passkey tests is served on this machine.
    "network.dns.localDomains": "passkey.test",
    "extensions.webextensions.uuids": JSON.stringify({ [GECKO_ID]: FIREFOX_UUID }),
    "intl.accept_languages": o.locale === "de-DE" ? "de-DE, de" : "en-US, en",
    // 0: dark, 1: light, for pages and extension pages alike.
    "layout.css.prefers-color-scheme.content-override": o.scheme === "dark" ? 0 : 1,
    "ui.systemUsesDarkTheme": o.scheme === "dark" ? 1 : 0,
    "devtools.debugger.remote-enabled": true,
    "devtools.debugger.prompt-connection": false,
    "devtools.chrome.enabled": true,
    "browser.shell.checkDefaultBrowser": false,
    // After kill(): no safe mode question, no restored tabs.
    "toolkit.startup.max_resumed_crashes": -1,
    "browser.sessionstore.resume_from_crash": false,
    "browser.startup.homepage_override.mstone": "ignore",
    "browser.aboutwelcome.enabled": false,
    "datareporting.policy.dataSubmissionEnabled": false,
    "toolkit.telemetry.reportingpolicy.firstRun": false,
    "app.update.enabled": false,
    "extensions.autoDisableScopes": 0,
    ...(o.allow === undefined ? {} : { "extensions.webextOptionalPermissionPrompts": false }),
    ...(o.sites === undefined ? {} : { "network.dns.localDomains": o.sites.join(",") }),
    // A browser restart in the tests reinstalls the temporary add-on: keep
    // its storage.local and IndexedDB (same moz-extension UUID) as a
    // permanently installed add-on keeps them across a restart.
    "extensions.webextensions.keepStorageOnUninstall": true,
    "extensions.webextensions.keepUuidOnUninstall": true,
  };
}

async function launchFirefox(o: LaunchOptions): Promise<ExtDriver> {
  const keep = o.profile !== undefined;
  const profile = o.profile ?? mkdtempSync(join(tmpdir(), "pr-e00-firefox-"));
  writeFileSync(join(profile, "user.js"), Object.entries(firefoxPrefs(o)).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join("\n"));
  const exe = process.platform === "darwin" && existsSync(MAC_FIREFOX) ? MAC_FIREFOX : firefox.executablePath();
  const rdpPort = o.port + 1000;
  const child: ChildProcess = spawn(exe, ["-marionette", "-headless", "-no-remote", "-profile", profile, "-start-debugger-server", String(rdpPort)], {
    stdio: ["ignore", "ignore", "ignore"],
    // Marionette counts moz-extension:// tabs as privileged browsing
    // contexts and refuses scripts in them without this switch. It only
    // affects this test browser, which runs no web content.
    env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
  });
  const exited = new Promise<void>((ok) => child.once("exit", () => { ok(); }));
  const kill = async () => {
    child.kill("SIGTERM");
    const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
    await exited;
    clearTimeout(timer);
    if (!keep) rmSync(profile, { recursive: true, force: true });
  };
  let m: Marionette;
  try {
    m = await Marionette.connect(o.port, Date.now() + 30000);
    if (o.sites !== undefined) await m.acceptTestCertificates();
    await m.command("Addon:Install", { path: FIREFOX_BUILD, temporary: true });
    // The extension opens its setup page on install (07 §4.1); that tab is
    // the way into the moz-extension origin, which Marionette may not navigate to directly.
    const until = Date.now() + 15000;
    for (;;) {
      const handles = (await m.command("WebDriver:GetWindowHandles")) as string[];
      const last = handles.at(-1);
      if (handles.length > 1 && last !== undefined) {
        await m.command("WebDriver:SwitchToWindow", { handle: last });
        const url = (await m.command("WebDriver:GetCurrentURL")) as string;
        if (url.startsWith("moz-extension://")) break;
      }
      if (Date.now() > until) throw new Error("the extension did not open its setup tab");
      await new Promise((ok) => setTimeout(ok, 50));
    }
  } catch (e) {
    await kill();
    throw e;
  }
  const base = `moz-extension://${FIREFOX_UUID}`;
  let chrome: Size | undefined;

  const driver: ExtDriver = {
    name: "firefox",
    base,
    marionette: m,
    async open(path, size) {
      if (size !== undefined) {
        chrome ??= await driver.evaluate(() => ({ width: window.outerWidth - window.innerWidth, height: window.outerHeight - window.innerHeight }), null);
        await m.command("WebDriver:SetWindowRect", { width: size.width + chrome.width, height: size.height + chrome.height });
      }
      const target = `${base}/${path}`;
      // A new document has a new time origin; that tells the old page from the new one.
      const before = await m.run<number>("const done = arguments[arguments.length - 1]; done(performance.timeOrigin);").catch(() => 0);
      await m.run("const done = arguments[arguments.length - 1]; const u = arguments[0]; const same = location.href.split('#')[0] === u.split('#')[0]; if (location.href === u) location.reload(); else if (same && u.includes('#')) { location.href = u; location.reload(); } else location.href = u; done(null);", [target]);
      const until = Date.now() + 15000;
      for (;;) {
        await new Promise((ok) => setTimeout(ok, 50));
        const state = await m
          .run<{ origin: number; ready: string } | null>("const done = arguments[arguments.length - 1]; done({ origin: performance.timeOrigin, ready: document.readyState });")
          .catch(() => undefined);
        if (state !== undefined && state !== null && state.origin !== before && state.ready === "complete") return;
        if (Date.now() > until) throw new Error(`could not open ${target}`);
      }
    },
    async evaluate(fn, arg) {
      const body = `const done = arguments[arguments.length - 1];
        Promise.resolve().then(() => (${fn.toString()})(arguments[0])).then((v) => done({ v }), (e) => done({ e: String(e) }));`;
      const r = await m.run<{ v?: unknown; e?: string }>(body, [arg]);
      if (r.e !== undefined) throw new Error(r.e);
      return r.v as never;
    },
    async press(...keys) {
      for (const k of keys) {
        const parts = k.split("+");
        const main = parts.pop() ?? "";
        const mods = parts.map((p) => KEYS[p] ?? p);
        const key = KEYS[main] ?? main;
        const actions = [...mods.map((v) => ({ type: "keyDown", value: v })), { type: "keyDown", value: key }, { type: "keyUp", value: key }, ...mods.reverse().map((v) => ({ type: "keyUp", value: v }))];
        await m.command("WebDriver:PerformActions", { actions: [{ type: "key", id: "keyboard", actions }] });
        await m.command("WebDriver:ReleaseActions");
      }
    },
    async screenshot(file, element) {
      let id: string | undefined;
      if (element !== undefined) {
        const ref = (await m.command("WebDriver:FindElement", { using: "css selector", value: element })) as Record<string, string>;
        id = Object.values(ref)[0];
      }
      const png = (await m.command("WebDriver:TakeScreenshot", { full: false, hash: false, ...(id === undefined ? {} : { id }) })) as string;
      writeFileSync(file, Buffer.from(png, "base64"));
    },
    async stopBackground() {
      await terminateFirefoxBackground(rdpPort);
    },
    async kill() {
      await killTree(profile);
      await exited;
      m.close();
    },
    async close() {
      m.close();
      await kill();
    },
  };
  return driver;
}
