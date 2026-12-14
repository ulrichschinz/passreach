// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// E-05: login fields inside open shadow roots and same-origin iframes are
// filled (closed roots only through the extension APIs, not in a plain
// page); sandboxed and cross-origin frames are never entered (a
// cross-origin frame is only reported, for the confirmation naming it).

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(resolve(here, "../src/fill/detect.ts"), "utf8");
const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
const bundle = `(() => { ${js.replace(/^export /gm, "")}\n window.__prFill = { fillDocument, crossOriginFrames }; })();`;

const ORIGIN = "https://login.frames.test";
const LOGIN = `<!doctype html><form action="/s"><label>E-Mail <input id="u" name="email" type="email" autocomplete="username"></label><label>Passwort <input id="p" name="pw" type="password"></label><button>Anmelden</button></form>`;

async function serve(page: Page, pages: Record<string, string>): Promise<void> {
  for (const [path, body] of Object.entries(pages)) {
    await page.route(`${ORIGIN}${path}`, (route) => route.fulfill({ status: 200, contentType: "text/html", body }));
  }
  await page.route("https://other.test/**", (route) => route.fulfill({ status: 200, contentType: "text/html", body: LOGIN }));
}

async function fill(page: Page): Promise<{ username: boolean; password: boolean; frame?: string; frames: string[] }> {
  await page.addScriptTag({ content: bundle });
  return page.evaluate(() => {
    const f = (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => { username: boolean; password: boolean; frame?: string }; crossOriginFrames: (d: Document) => string[] } }).__prFill;
    return { ...f.fillDocument(document, "U-sentinel", "P-sentinel"), frames: f.crossOriginFrames(document) };
  });
}

test("fills a login form in nested open shadow roots", async ({ page }) => {
  await serve(page, {
    "/shadow.html": `<!doctype html><div id="host"></div><script>
      const outer = document.getElementById("host").attachShadow({ mode: "open" });
      outer.innerHTML = '<div id="inner"></div>';
      const inner = outer.getElementById("inner").attachShadow({ mode: "open" });
      inner.innerHTML = ${JSON.stringify(LOGIN)};
    </script>`,
  });
  await page.goto(`${ORIGIN}/shadow.html`);
  const r = await fill(page);
  expect(r.username && r.password).toBe(true);
  const values = await page.evaluate(() => {
    const inner = document.getElementById("host")?.shadowRoot?.getElementById("inner")?.shadowRoot;
    return [inner?.querySelector<HTMLInputElement>("#u")?.value, inner?.querySelector<HTMLInputElement>("#p")?.value];
  });
  expect(values).toEqual(["U-sentinel", "P-sentinel"]);
});

test("does not enter a closed shadow root", async ({ page }) => {
  await serve(page, {
    "/closed.html": `<!doctype html><div id="host"></div><script>
      window.__root = document.getElementById("host").attachShadow({ mode: "closed" });
      window.__root.innerHTML = ${JSON.stringify(LOGIN)};
    </script>`,
  });
  await page.goto(`${ORIGIN}/closed.html`);
  const r = await fill(page);
  expect(r.username || r.password).toBe(false);
});

test("fills a login form in a visible same-origin iframe", async ({ page }) => {
  await serve(page, {
    "/outer.html": `<!doctype html><h1>Portal</h1><iframe id="f" src="/inner.html" style="width:400px;height:300px;border:0"></iframe>`,
    "/inner.html": LOGIN,
  });
  await page.goto(`${ORIGIN}/outer.html`);
  await page.frameLocator("#f").locator("#p").waitFor();
  const r = await fill(page);
  expect(r).toMatchObject({ username: true, password: true, frame: "same-origin" });
  expect(await page.frameLocator("#f").locator("#p").inputValue()).toBe("P-sentinel");
});

test("never fills a sandboxed or a cross-origin iframe; reports the cross-origin host", async ({ page }) => {
  await serve(page, {
    "/mixed.html": `<!doctype html><iframe id="s" sandbox="allow-forms allow-scripts" src="/inner.html" style="width:400px;height:300px"></iframe><iframe id="x" src="https://other.test/login.html" style="width:400px;height:300px"></iframe>`,
    "/inner.html": LOGIN,
  });
  await page.goto(`${ORIGIN}/mixed.html`);
  await page.frameLocator("#x").locator("#p").waitFor();
  const r = await fill(page);
  expect(r.username || r.password).toBe(false);
  expect(r.frames).toEqual(["https://other.test"]);
  expect(await page.frameLocator("#s").locator("#p").inputValue()).toBe("");
  expect(await page.frameLocator("#x").locator("#p").inputValue()).toBe("");
});

// T-03 pages as checks: every page whose login sits in an open shadow root
// or a same-origin, unsandboxed frame and whose hit needs no confirmation
// must get exactly the expected fields. Each fixture host is served from
// its own directory under its real origin.

import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";

const sites = resolve(here, "../../../tests/sites/hosts");
interface TField { id: string; css: string; frame?: string; shadow?: string[]; shadowMode?: string }
interface TFrame { path: string[]; origin: string; sandbox?: boolean }
interface TCase { level: string; outcome: string; frame?: string; carried?: boolean; values?: Record<string, string>; confirmation?: unknown }
interface TExp { id: string; kind: string; render: string; fields?: TField[]; frames?: Record<string, TFrame>; fill?: TCase[]; served: { origin: string; path: string } }

function nestedCases(): { e: TExp; values: Record<string, string> }[] {
  const out: { e: TExp; values: Record<string, string> }[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as TExp;
      if (e.kind !== "form" || e.render !== "static" || e.fields === undefined) continue;
      const nested = e.fields.some((f) => f.frame !== undefined || f.shadow !== undefined);
      if (!nested || e.fields.some((f) => f.shadowMode === "closed")) continue;
      const fc = e.fill?.find((c) => c.outcome === "fill" && c.level === "hit" && c.carried !== true && (c.confirmation ?? null) === null);
      if (fc?.values === undefined) continue;
      const kinds = Object.values(fc.values);
      if (kinds.length === 0 || !kinds.every((k) => k === "username" || k === "password")) continue;
      const frame = fc.frame === undefined ? undefined : e.frames?.[fc.frame];
      if (frame !== undefined && (frame.sandbox === true || frame.origin !== e.served.origin)) continue;
      out.push({ e, values: fc.values });
    }
  }
  return out.sort((a, b) => a.e.id.localeCompare(b.e.id));
}

const nested = nestedCases();

test("T-03: at least 4 pages with logins in frames or shadow roots qualify", () => {
  expect(nested.length).toBeGreaterThanOrEqual(4);
});

for (const { e, values } of nested) {
  test(`T-03 fills ${e.id}`, async ({ page }) => {
    await page.route(/^https:\/\/[^/]+\.test(:\d+)?\//, (route) => {
      const u = new URL(route.request().url());
      const file = join(sites, u.hostname, decodeURIComponent(u.pathname).replace(/^\//, ""));
      if (!file.startsWith(sites) || !existsSync(file)) return route.fulfill({ status: 404, body: "" });
      return route.fulfill({ status: 200, contentType: file.endsWith(".html") ? "text/html" : "text/plain", body: readFileSync(file, "utf8") });
    });
    await page.goto(`${e.served.origin}${e.served.path}`);
    await page.waitForLoadState("load");
    const r = await fill(page);
    expect(r.username || r.password).toBe(true);
    for (const f of e.fields ?? []) {
      const fr = f.frame === undefined ? undefined : e.frames?.[f.frame];
      let scope = fr === undefined ? page.locator(":root") : page.frameLocator(fr.path.join(" ")).locator(":root");
      for (const s of f.shadow ?? []) scope = scope.locator(s);
      const value = await scope.locator(f.css).first().inputValue({ timeout: 2000 }).catch(() => "");
      const want = values[f.id];
      const expected = want === "username" ? "U-sentinel" : want === "password" ? "P-sentinel" : undefined;
      if (expected !== undefined) expect(value, `${f.id} (${f.css})`).toBe(expected);
      else expect(value, `${f.id} must stay untouched`).not.toMatch(/sentinel/);
    }
  });
}
