// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// After a fill the password field may turn into a text field (ADR 0207,
// ADR 0837). If the page does it by itself, what the fill wrote is cleared.
// If the user clicks the page's "show password", nothing is. What the user
// typed is never cleared. The clicks and keys here are real ones.

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const js = ts.transpileModule(readFileSync(resolve(here, "../src/fill/detect.ts"), "utf8"), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText.replace(/^export /gm, "");
const bundle = `(() => { ${js}\n window.__prFill = { fillDocument, fillNewPassword }; })();`;

const PW = "Aus-Dem-Tresor-1";
const USER = "mara@example.org";
const U = '<label>Benutzername <input id="u" name="user"></label>';
const P = '<label>Kennwort <input id="p" type="password" name="pw"></label>';
const FLIP = "(()=>{const f=window.fld||p;f.type=f.type==='text'?'password':'text'})()";
const EYE = `<button type="button" id="eye" onclick="${FLIP}">Anzeigen</button>`;
const IN = "<button>Anmelden</button>";

type Win = { fld?: HTMLInputElement; __prFill: { fillDocument(d: Document, u?: string, p?: string): { username: boolean; password: boolean }; fillNewPassword(d: Document, p: string): { filled: number } } };

async function open(page: Page, body: string): Promise<void> {
  await page.route("**/*", (r) => r.fulfill({ contentType: "text/html", body: `<!doctype html><html lang="de"><meta charset="utf-8"><title>x</title>${body}</html>` }));
  await page.goto("https://formen-fill.test/login");
  await page.addScriptTag({ content: bundle });
}
const fill = (page: Page) => page.evaluate(([u, p]) => (window as unknown as Win).__prFill.fillDocument(document, u, p), [USER, PW] as const);
/** User name, password and the password field's type (in the open shadow root of `x-l` too). */
const state = (page: Page) => Promise.all([page.locator("#u").inputValue(), page.locator("#p").inputValue(), page.locator("#p").getAttribute("type")]);
/** The page shows the password by itself. */
const show = (page: Page) => page.evaluate(() => { (document.getElementById("p") as HTMLInputElement).type = "text"; });
/** Longer than a click counts, so that no earlier one explains what comes. */
const later = (page: Page) => page.waitForTimeout(1200);

/** name → page and what the user presses to show the password. */
const SHOWS: Record<string, [body: string, css: string]> = {
  "a button that says so": [`<form>${U}${P}${EYE}${IN}</form>`, "#eye"],
  "an icon without a word": [`<form>${U}${P}<span onclick="${FLIP}"><svg id="eye" width="20" height="20"><rect width="20" height="20"/></svg></span>${IN}</form>`, "#eye"],
  "a button in another language": [`<form>${U}${P}<button type="button" id="eye" onclick="${FLIP}">Afficher</button>${IN}</form>`, "#eye"],
  "a checkbox": [`<form>${U}${P}<label><input type="checkbox" id="eye" onchange="${FLIP}"> Passwort anzeigen</label>${IN}</form>`, "#eye"],
  "a checkbox below the form": [`<form>${U}${P}${IN}</form><label><input type="checkbox" id="eye" onchange="${FLIP}"> Passwort anzeigen</label>`, "#eye"],
  "a page that takes its time": [`<form>${U}${P}<button type="button" id="eye" onclick="setTimeout(()=>${FLIP},200)">Anzeigen</button>${IN}</form>`, "#eye"],
  "a button that reacts to the press": [`<form>${U}${P}<button type="button" id="eye" onmousedown="${FLIP}">Halten</button>${IN}</form>`, "#eye"],
  "a page without a form": [`<main><div>${U}${P}<i id="eye" style="display:inline-block;width:20px;height:20px" onclick="${FLIP}"></i></div><div><button>Anmelden</button></div></main>`, "#eye"],
  "an open shadow root": [`<x-l></x-l><script>{const r=document.querySelector("x-l").attachShadow({mode:"open"});r.innerHTML=${JSON.stringify(`<form>${U}${P}${EYE}${IN}</form>`).replace(/<\//g, "<\\/")};window.fld=r.getElementById("p")}</script>`, "#eye"],
};
for (const [name, [body, css]] of Object.entries(SHOWS)) {
  test(`the user shows the password, nothing is cleared: ${name}`, async ({ page }) => {
    await open(page, body);
    expect(await fill(page)).toMatchObject({ username: true, password: true });
    await page.click(css);
    await expect.poll(() => state(page)).toEqual([USER, PW, "text"]);
    await page.waitForTimeout(100);
    expect(await state(page)).toEqual([USER, PW, "text"]);
  });
}

test("the user shows and types in a closed shadow root, nothing is cleared", async ({ page }) => {
  // The browser opens closed roots to an extension; the window's events still name only the host.
  await page.addInitScript(() => {
    const roots = new WeakMap<Element, ShadowRoot>();
    // eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the element as `this`
    const attach = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (o) {
      const root = Reflect.apply(attach, this, [o]);
      roots.set(this, root);
      return root;
    };
    Object.assign(window, { chrome: { dom: { openOrClosedShadowRoot: (e: Element) => roots.get(e) ?? null } }, rootOf: (e: Element) => roots.get(e) });
  });
  const inner = `<form>${U}${P}${EYE}${IN}</form>`;
  await open(page, `<x-l></x-l><script>{const r=document.querySelector("x-l").attachShadow({mode:"closed"});r.innerHTML=${JSON.stringify(inner).replace(/<\//g, "<\\/")};window.fld=r.getElementById("p")}</script>`);
  const inside = <T>(css: string, get: "value" | "type" | "place") =>
    page.evaluate(([css, get]) => {
      const root = (window as unknown as { rootOf(e: Element | null): ShadowRoot }).rootOf(document.querySelector("x-l"));
      const el = root.querySelector(css) as HTMLInputElement;
      const r = el.getBoundingClientRect();
      return get === "place" ? { x: r.x + r.width / 2, y: r.y + r.height / 2 } : el[get];
    }, [css, get] as const) as Promise<T>;
  const press = async (css: string) => {
    const { x, y } = await inside<{ x: number; y: number }>(css, "place");
    await page.mouse.click(x, y);
  };
  const now = () => Promise.all([inside("#u", "value"), inside("#p", "value"), inside("#p", "type")]);
  expect(await fill(page)).toMatchObject({ username: true, password: true });
  await press("#eye");
  await expect.poll(now).toEqual([USER, PW, "text"]);
  await press("#eye");
  await press("#p");
  await page.keyboard.press("End");
  await page.keyboard.type("x");
  await later(page);
  await page.evaluate(() => { const f = (window as unknown as Win).fld; if (f !== undefined) f.type = "text"; });
  await page.waitForTimeout(100);
  expect(await now()).toEqual([USER, `${PW}x`, "text"]);
});

test("the user shows the password with the keyboard", async ({ page }) => {
  await open(page, `<form>${U}${P}${EYE}${IN}</form>`);
  await fill(page);
  await page.locator("#eye").press("Enter");
  await expect.poll(() => state(page)).toEqual([USER, PW, "text"]);
});

test("hidden again by the user, a page that shows it later by itself is stopped", async ({ page }) => {
  await open(page, `<form>${U}${P}${EYE}${IN}</form>`);
  await fill(page);
  await page.click("#eye");
  await page.click("#eye");
  expect(await state(page)).toEqual([USER, PW, "password"]);
  await later(page);
  await show(page);
  await expect.poll(() => state(page)).toEqual(["", "", "text"]);
});

test("what the user typed stays, whoever shows it", async ({ page }) => {
  const body = `<form>${U}${P}${EYE}${IN}</form>`;
  // Both typed over what was filled.
  await open(page, body);
  await fill(page);
  for (const [css, text] of [["#u", "ich"], ["#p", "Von-Hand-9"]] as const) {
    await page.locator(css).press("ControlOrMeta+a");
    await page.keyboard.type(text);
  }
  await show(page);
  await page.waitForTimeout(100);
  expect(await state(page)).toEqual(["ich", "Von-Hand-9", "text"]);
  // Only the password typed: it is the user's to show, and the name stays too.
  await open(page, body);
  await fill(page);
  await page.locator("#p").press("ControlOrMeta+a");
  await page.keyboard.type("Von-Hand-9");
  await show(page);
  await page.waitForTimeout(100);
  expect(await state(page)).toEqual([USER, "Von-Hand-9", "text"]);
  // The name was typed before, the fill brought the password only.
  await open(page, body);
  await page.locator("#u").click();
  await page.keyboard.type("ich");
  await page.evaluate((p) => (window as unknown as Win).__prFill.fillDocument(document, undefined, p), PW);
  await show(page);
  await expect.poll(() => state(page)).toEqual(["ich", "", "text"]);
  // The name typed is the one filled.
  await open(page, body);
  await page.locator("#u").click();
  await page.keyboard.type(USER);
  await fill(page);
  await show(page);
  await expect.poll(() => state(page)).toEqual([USER, "", "text"]);
  // The name typed after the fill.
  await open(page, body);
  await fill(page);
  await page.locator("#u").press("End");
  await page.keyboard.type("x");
  await show(page);
  await expect.poll(() => state(page)).toEqual([`${USER}x`, "", "text"]);
});

test("a name typed into a sign-up form stays when the page shows the generated password", async ({ page }) => {
  await open(page, `<h1>Registrieren</h1><form>${U}<label>Neues Kennwort <input id="p" type="password" autocomplete="new-password"></label><button>Konto erstellen</button></form>`);
  await page.locator("#u").click();
  await page.keyboard.type("ich");
  expect(await page.evaluate((p) => (window as unknown as Win).__prFill.fillNewPassword(document, p), PW)).toMatchObject({ filled: 1 });
  await show(page);
  await expect.poll(() => state(page)).toEqual(["ich", "", "text"]);
});

/** name → page and what happens after the fill; the page then shows the password without being asked. */
const ATTACKS: Record<string, [body: string, act: (page: Page) => Promise<unknown>]> = {
  "by itself": [`<form>${U}${P}${IN}</form>`, show],
  "when the field gets the value": [`<form>${U}${P}${IN}</form><script>p.addEventListener("input",()=>{p.type="text"})</script>`, () => Promise.resolve()],
  "50 ms after the focus": [`<form>${U}${P}${IN}</form><script>p.addEventListener("focus",()=>setTimeout(()=>{p.type="text"},50))</script>`, () => Promise.resolve()],
  "when the user clicks into the field": [`<form>${U}${P}${IN}</form><script>p.addEventListener("click",()=>{p.type="text"})</script>`, (page) => page.click("#p")],
  "when the user clicks into the user name": [`<form>${U}${P}${IN}</form><script>u.addEventListener("click",()=>{p.type="text"})</script>`, (page) => page.click("#u")],
  "with a click of its own on the eye": [`<form>${U}${P}${EYE}${IN}</form>`, (page) => page.evaluate(() => { document.getElementById("eye")?.click(); })],
  "with events that look like typing": [`<form>${U}${P}${IN}</form>`, (page) => page.evaluate(() => {
    const p = document.getElementById("p") as HTMLInputElement;
    for (const el of [document.getElementById("u"), p]) el?.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true }));
    p.type = "text";
  })],
  "when the user signs in": [`<form onsubmit="return false">${U}${P}<button id="go">Anmelden</button></form><script>go.addEventListener("click",()=>{p.type="text"})</script>`, (page) => page.click("#go")],
  "when the user clicks elsewhere": [`<form>${U}${P}${IN}</form><button id="x" onclick="p.type='text'">Alle akzeptieren</button>`, (page) => page.click("#x")],
  "when the user clicks elsewhere, without a form": [`<div>${U}${P}${IN}</div><button id="x" onclick="p.type='text'">Alle akzeptieren</button>`, (page) => page.click("#x")],
  "when the user moves on with the keyboard": [`<form>${U}${P}${EYE}${IN}</form><script>eye.addEventListener("keydown",()=>{p.type="text"})</script>`, (page) => page.locator("#eye").press("Tab")],
  "long after a click": [`<form>${U}${P}<label><input type="checkbox" id="x"> Merken</label>${IN}</form><script>x.addEventListener("click",()=>setTimeout(()=>{p.type="text"},1500))</script>`, (page) => page.click("#x")],
};
for (const [name, [body, act]] of Object.entries(ATTACKS)) {
  test(`the page shows the password without the user, it is cleared: ${name}`, async ({ page }) => {
    await open(page, body);
    expect(await fill(page)).toMatchObject({ username: true, password: true });
    await act(page);
    await expect.poll(() => state(page)).toEqual(["", "", "text"]);
  });
}
