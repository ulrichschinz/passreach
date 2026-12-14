// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// E-07 "Generate and save" (07 §4.4): the content script puts a generated
// password into the new-password fields of a sign-up or change-password
// form (new and repeat), never into the current-password field or a login
// form, never when the form posts to another origin, and reports the user
// name typed into that form for the saved login.

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(resolve(here, "../src/fill/detect.ts"), "utf8");
const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
const bundle = `(() => { ${js.replace(/^export /gm, "")}\n window.__prGen = { fillNewPassword }; })();`;

const ORIGIN = "https://shop.generate.test";

async function run(page: Page, body: string): Promise<{ filled: number; username?: string; blocked?: string[] }> {
  await page.route(`${ORIGIN}/page.html`, (route) => route.fulfill({ status: 200, contentType: "text/html", body }));
  await page.goto(`${ORIGIN}/page.html`);
  await page.addScriptTag({ content: bundle });
  return page.evaluate(() => (window as unknown as { __prGen: { fillNewPassword: (d: Document, p: string) => { filled: number; username?: string; blocked?: string[] } } }).__prGen.fillNewPassword(document, "Gen-Sentinel-1"));
}

const value = (page: Page, id: string) => page.locator(`#${id}`).inputValue();

test("sign-up form: new and repeat get the value, the user name is reported", async ({ page }) => {
  const r = await run(
    page,
    `<!doctype html><h1>Create account</h1><form action="/join"><input id="u" name="email" type="email" autocomplete="username" value="dana@example.org"><input id="p1" type="password" autocomplete="new-password"><input id="p2" type="password" autocomplete="new-password"><button>Sign up</button></form>`,
  );
  expect(r).toEqual({ filled: 2, username: "dana@example.org" });
  expect(await value(page, "p1")).toBe("Gen-Sentinel-1");
  expect(await value(page, "p2")).toBe("Gen-Sentinel-1");
  expect(await value(page, "u")).toBe("dana@example.org");
});

test("sign-up form without autocomplete hints: by the form's words", async ({ page }) => {
  const r = await run(page, `<!doctype html><form action="/register"><label>Name <input id="u" name="user"></label><label>Passwort <input id="p1" type="password"></label><button>Registrieren</button></form>`);
  expect(r.filled).toBe(1);
  expect(await value(page, "p1")).toBe("Gen-Sentinel-1");
});

test("change-password form: the current password stays empty", async ({ page }) => {
  const r = await run(
    page,
    `<!doctype html><form action="/pw"><label>Current password <input id="c" type="password" autocomplete="current-password"></label><label>New password <input id="n1" type="password" autocomplete="new-password"></label><label>Repeat new password <input id="n2" type="password" autocomplete="new-password"></label><button>Change</button></form>`,
  );
  expect(r.filled).toBe(2);
  expect(await value(page, "c")).toBe("");
  expect(await value(page, "n1")).toBe("Gen-Sentinel-1");
  expect(await value(page, "n2")).toBe("Gen-Sentinel-1");
});

test("a login form gets nothing", async ({ page }) => {
  const r = await run(page, `<!doctype html><form action="/s"><input id="u" name="email" autocomplete="username"><input id="p" type="password" autocomplete="current-password"><button>Sign in</button></form>`);
  expect(r.filled).toBe(0);
  expect(await value(page, "p")).toBe("");
});

test("a form posting to another origin is refused", async ({ page }) => {
  const r = await run(page, `<!doctype html><form action="https://evil.test/collect"><input id="u" name="email" autocomplete="username"><input id="p1" type="password" autocomplete="new-password"><button>Sign up</button></form>`);
  expect(r.filled).toBe(0);
  expect(r.blocked).toEqual(["https://evil.test"]);
  expect(await value(page, "p1")).toBe("");
});
