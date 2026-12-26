// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Single checks of the two content scripts (fill.js, capture.js), each on
// its own: every test here fails when the one check it names is taken out.
// The scripts run in a web page with a runtime API of the test's own, so
// the test can send what the background would send to a tab that went to
// another page in between, and can see what a page causes to be reported.

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import { build } from "vite";

const EXT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ID = "passreach@test";
const HERE = "https://login.one.test";
const ELSEWHERE = "https://bank.test";
const FORM = `<form action="/in"><input id="u" name="email" type="email" autocomplete="username"><input id="p" name="pw" type="password" autocomplete="current-password"><button>Sign in</button></form>`;
const NEW = `<form action="/in"><input id="n" type="password" autocomplete="new-password"><input id="r" type="password" autocomplete="new-password"><button>Sign up</button></form>`;
/** Without a form: nothing but the script's own rules turns a click or a key into a submission. */
const LOOSE = `<input id="u" name="email" type="email" autocomplete="username"><input id="p" name="pw" type="password" autocomplete="current-password"><button id="b">Sign in</button>`;

/** One content script as the build makes it: a classic script. */
async function script(entry: string): Promise<string> {
  const out = await build({ root: EXT, configFile: false, logLevel: "error", publicDir: false, build: { write: false, target: "es2022", lib: { entry, formats: ["iife"], name: "passreachTest", fileName: () => "x.js" } } });
  const chunk = (Array.isArray(out) ? out[0] : out) as { output: { code?: string }[] };
  return chunk.output[0]?.code ?? "";
}
let fill = "";
let capture = "";
test.beforeAll(async () => {
  fill = await script("src/fill/content.ts");
  capture = await script("src/fill/capture.ts");
});

interface World {
  listeners: ((m: unknown, sender: { id?: string }, reply: (r: unknown) => void) => void)[];
  reported: { params: { username: string | null; password: string } }[];
}

/** Opens `body` on HERE with the test's runtime API in every frame. */
async function open(page: Page, body: string, frame = "", headers: Record<string, string> = {}): Promise<void> {
  await page.addInitScript((id) => {
    const w: World = { listeners: [], reported: [] };
    const runtime = { id, onMessage: { addListener: (cb: World["listeners"][number]) => void w.listeners.push(cb) }, sendMessage: (m: World["reported"][number]) => { w.reported.push(m); return Promise.resolve(null); } };
    Object.assign(globalThis, { browser: { runtime }, world: w });
  }, ID);
  await page.route("**/*", (route) => {
    const path = new URL(route.request().url()).pathname;
    return route.fulfill({ contentType: "text/html", headers, body: `<!doctype html><title>t</title>${path === "/frame" ? frame : path === "/" ? body : ""}` });
  });
  await page.goto(`${HERE}/`);
}

/** Sends the fill script one command; what it answered. */
const command = (page: Page, message: Record<string, unknown>, sender = ID) =>
  page.evaluate(
    ({ message, sender }) => {
      let answer: unknown;
      for (const cb of (globalThis as unknown as { world: World }).world.listeners) cb({ v: 1, ...message }, { id: sender }, (r) => { answer = r; });
      return answer;
    },
    { message, sender },
  );
const value = (page: Page, id: string) => page.locator(id).inputValue();

test("a login checked for another origin is not filled: the tab went on in between", async ({ page }) => {
  await open(page, FORM);
  await page.evaluate(fill);
  const login = { kind: "fill.do", username: "mara", password: "SECRET-1" };
  // The last one is this host on another port: another origin.
  for (const origin of [ELSEWHERE, "http://login.one.test", `${HERE}:8443`]) {
    expect(await command(page, { ...login, origin })).toEqual({ username: false, password: false });
    expect([await value(page, "#u"), await value(page, "#p")]).toEqual(["", ""]);
  }
  expect(await command(page, { ...login, origin: HERE })).toMatchObject({ username: true, password: true });
  expect(await value(page, "#p")).toBe("SECRET-1");
});

test("a value for one field checked for another origin is not filled", async ({ page }) => {
  await open(page, FORM);
  await page.evaluate(fill);
  await page.locator("#p").focus();
  const field = { kind: "fill.field", role: "password", value: "SECRET-1" };
  expect(await command(page, { ...field, origin: ELSEWHERE })).toEqual({ filled: false });
  expect(await value(page, "#p")).toBe("");
  expect(await command(page, { ...field, origin: HERE })).toMatchObject({ filled: true });
  expect(await value(page, "#p")).toBe("SECRET-1");
});

test("a new password made for another origin is not filled", async ({ page }) => {
  await open(page, NEW);
  await page.evaluate(fill);
  const made = { kind: "fill.newPassword", password: "Made-Up-Pass-1!" };
  expect(await command(page, { ...made, origin: ELSEWHERE })).toEqual({ filled: 0 });
  expect([await value(page, "#n"), await value(page, "#r")]).toEqual(["", ""]);
  expect(await command(page, { ...made, origin: HERE })).toMatchObject({ filled: 2 });
});

test("a command that is not from this extension is not answered", async ({ page }) => {
  await open(page, FORM);
  await page.evaluate(fill);
  expect(await command(page, { kind: "fill.do", origin: HERE, username: "mara", password: "SECRET-1" }, "other@test")).toBeUndefined();
  expect(await value(page, "#p")).toBe("");
});

const reported = (page: Page) => page.evaluate(() => (globalThis as unknown as { world: World }).world.reported.map((m) => m.params.password));

test("only what the user did counts as a submitted login, not events the page makes", async ({ page }) => {
  await open(page, `<div id="form">${FORM}</div>`);
  await page.evaluate(capture);
  await page.fill("#u", "mara");
  await page.fill("#p", "Typed-1");
  await page.evaluate(() => {
    // Firefox sends the form even for a submit event the page made up.
    document.querySelector("form")?.addEventListener("submit", (e) => { e.preventDefault(); });
    document.querySelector("form")?.dispatchEvent(new SubmitEvent("submit", { bubbles: true, cancelable: true }));
  });
  expect(await reported(page)).toEqual([]);
  await page.evaluate((html) => {
    (document.querySelector("#form") as HTMLElement).innerHTML = html;
  }, LOOSE);
  await page.fill("#p", "Typed-2");
  await page.evaluate(() => {
    document.querySelector<HTMLElement>("#b")?.click();
  });
  expect(await reported(page)).toEqual([]);
  await page.evaluate(() => {
    document.querySelector("#p")?.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
  });
  expect(await reported(page)).toEqual([]);
  // The same three by the user.
  await page.click("#b");
  expect(await reported(page)).toEqual(["Typed-2"]);
  await page.fill("#p", "Typed-3");
  await page.press("#p", "Enter");
  expect(await reported(page)).toEqual(["Typed-2", "Typed-3"]);
});

test("the form's own submission is reported, also when the page starts it", async ({ page }) => {
  await open(page, FORM);
  await page.evaluate(capture);
  await page.fill("#u", "mara@one.test");
  await page.fill("#p", "Typed-1");
  await page.evaluate(() => {
    const form = document.querySelector("form") as HTMLFormElement;
    form.addEventListener("submit", (e) => { e.preventDefault(); });
    form.requestSubmit();
  });
  expect(await reported(page)).toEqual(["Typed-1"]);
});

test("a login submitted in a frame is not reported", async ({ page }) => {
  await open(page, `<iframe src="/frame"></iframe>`, LOOSE);
  const frame = page.frames()[1];
  if (frame === undefined) throw new Error("no frame");
  await frame.waitForSelector("#p");
  await frame.evaluate(capture);
  await frame.fill("#u", "mara");
  await frame.fill("#p", "Typed-1");
  await frame.click("#b");
  expect(await frame.evaluate(() => (globalThis as unknown as { world: World }).world.reported.length)).toBe(0);
});

test("a login submitted in a sandboxed document is not reported: it has the host's address, not its origin", async ({ page }) => {
  for (const [policy, want] of [["sandbox allow-scripts allow-forms", []], ["sandbox allow-scripts allow-forms allow-same-origin", ["Typed-1"]]] as const) {
    await open(page, LOOSE, "", { "content-security-policy": policy });
    await page.evaluate(capture);
    await page.fill("#p", "Typed-1");
    await page.click("#b");
    expect(await reported(page), policy).toEqual(want);
  }
});

test("a password made by PassReach and not saved yet is reported from a button that a script serves", async ({ page }) => {
  const button = `<button type="button" id="b">Save</button>`;
  const change = `<form><input id="o" type="password" autocomplete="current-password"><input id="n" type="password" autocomplete="new-password"><input id="r" type="password" autocomplete="new-password">${button}</form>`;
  const signUp = `<form><input id="u" type="email" autocomplete="username"><input id="n" type="password" autocomplete="new-password">${button}</form>`;
  for (const body of [change, signUp]) {
    await open(page, body);
    await page.evaluate(fill);
    await page.evaluate(capture);
    // Only the current password is typed; on the sign-up page nothing is.
    if (body === change) {
      await page.click("#o");
      await page.keyboard.type("Old-1");
    }
    await page.focus("#n");
    expect(await command(page, { kind: "fill.field", origin: HERE, role: "password", value: "Made-Up-Pass-1!", repeat: true })).toMatchObject({ filled: true });
    await page.click("#b");
    expect(await reported(page)).toEqual(["Made-Up-Pass-1!"]);
  }
});

test("a saved password that the user had filled into a field is not reported from a button that a script serves", async ({ page }) => {
  await open(page, `<form><input id="u" type="email" autocomplete="username"><input id="n" type="password" autocomplete="current-password"><button type="button" id="b">Sign in</button></form>`);
  await page.evaluate(fill);
  await page.evaluate(capture);
  // The same with typing first: the script looks at the passwords from then on.
  for (const typing of [false, true]) {
    if (typing) {
      await page.fill("#n", "");
      await page.click("#n");
      await page.keyboard.type("Old-1");
    }
    await page.focus("#n");
    expect(await command(page, { kind: "fill.field", origin: HERE, role: "password", value: "Saved-Pass-1!" })).toMatchObject({ filled: true });
    await page.click("#b");
    expect(await reported(page)).toEqual([]);
  }
});

test("a password made by PassReach that the page cuts to its length is reported as the page has it", async ({ page }) => {
  await open(page, `<form><input id="u" type="email" autocomplete="username"><input id="n" type="password" autocomplete="new-password" oninput="this.value=this.value.slice(0,8)"><button type="button" id="b">Save</button></form>`);
  await page.evaluate(fill);
  await page.evaluate(capture);
  await page.focus("#n");
  await command(page, { kind: "fill.field", origin: HERE, role: "password", value: "Made-Up-Pass-1!", repeat: true });
  await page.click("#b");
  expect(await reported(page)).toEqual(["Made-Up-"]);
});
