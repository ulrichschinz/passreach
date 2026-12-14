// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// E-05: login fields inside open shadow roots and same-origin iframes are
// filled; sandboxed and cross-origin frames are never entered (a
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
