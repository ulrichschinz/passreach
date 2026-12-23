// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// One value into the focused field (E-05: context menu, keyboard
// commands; src/fill/field.ts). A password goes only into a password
// field, nothing into disabled or read-only fields, and a generated
// password also fills the form's empty repeat field.

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const transpile = (file: string) =>
  ts
    .transpileModule(readFileSync(resolve(here, file), "utf8"), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } })
    .outputText.replace(/^import .*$/gm, "")
    .replace(/^export /gm, "");
const bundle = `(() => { ${transpile("../src/fill/detect.ts")}\n${transpile("../src/fill/field.ts")}\n window.__prField = { fillFocused }; })();`;

const PAGE = `<form><input id="u" type="email"><input id="p" type="password"><input id="p2" type="password"><input id="ro" type="text" readonly></form>
<div id="host"></div>`;

type Win = { __prField: { fillFocused(d: Document, role: string, value: string, repeat?: boolean): { filled: boolean; blocked?: string[] } } };

test.beforeEach(async ({ page }) => {
  await page.setContent(PAGE);
  await page.addScriptTag({ content: bundle });
});

test("a password only into a password field; a username into a text field", async ({ page }) => {
  const r = await page.evaluate(() => {
    const f = (window as unknown as Win).__prField;
    const u = document.getElementById("u") as HTMLInputElement;
    const p = document.getElementById("p") as HTMLInputElement;
    u.focus();
    const intoText = f.fillFocused(document, "password", "s3cret").filled;
    const user = f.fillFocused(document, "username", "mara@example.org").filled;
    p.focus();
    const pass = f.fillFocused(document, "password", "s3cret").filled;
    const p2 = (document.getElementById("p2") as HTMLInputElement).value;
    return { intoText, user, pass, u: u.value, p: p.value, p2 };
  });
  expect(r).toEqual({ intoText: false, user: true, pass: true, u: "mara@example.org", p: "s3cret", p2: "" });
});

test("read-only fields stay empty; a generated password fills the empty repeat field", async ({ page }) => {
  const r = await page.evaluate(() => {
    const f = (window as unknown as Win).__prField;
    (document.getElementById("ro") as HTMLInputElement).focus();
    const ro = f.fillFocused(document, "username", "x").filled;
    (document.getElementById("p") as HTMLInputElement).focus();
    const gen = f.fillFocused(document, "password", "Gen-1234", true).filled;
    return { ro, gen, p: (document.getElementById("p") as HTMLInputElement).value, p2: (document.getElementById("p2") as HTMLInputElement).value, focused: document.activeElement?.id };
  });
  expect(r).toEqual({ ro: false, gen: true, p: "Gen-1234", p2: "Gen-1234", focused: "p" });
});

test("the focused field inside an open shadow root is found", async ({ page }) => {
  const r = await page.evaluate(() => {
    const f = (window as unknown as Win).__prField;
    const root = (document.getElementById("host") as HTMLElement).attachShadow({ mode: "open" });
    root.innerHTML = `<input id="s" type="text">`;
    (root.getElementById("s") as HTMLInputElement).focus();
    const ok = f.fillFocused(document, "otp", "123456").filled;
    return { ok, v: (root.getElementById("s") as HTMLInputElement).value };
  });
  expect(r).toEqual({ ok: true, v: "123456" });
});
