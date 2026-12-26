// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// The capture on common page shapes (ADR 0824): a password made visible,
// open shadow roots, buttons that submit nothing, links and boxes as the
// button, sign-up forms with a repeat field. And what must not make an
// offer: a click that leads elsewhere, and whatever a page does by itself.
// The content script runs in the page as in save-capture.spec.ts.

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const transpile = (file: string): string =>
  ts.transpileModule(readFileSync(resolve(here, file), "utf8"), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
const bundle = `(() => {
  window.__sent = [];
  window.chrome = { runtime: { sendMessage(m) { window.__sent.push(m.params); return Promise.resolve(null); } } };
  ${transpile("../src/fill/detect.ts").replace(/^export /gm, "")}
  ${transpile("../src/fill/capture.ts").replace(/^import .*$/gm, "")}
  window.addEventListener("submit", (e) => { e.preventDefault(); }, true);
  window.addEventListener("click", (e) => { if (e.composedPath().some((n) => n.localName === "a")) e.preventDefault(); }, true);
})();`;

const PW = "Von-Hand-9-xy";
const OLD = "Bisher-1-ab";
const U = '<label>Benutzername <input id="u" name="user"></label>';
const E = '<label>E-Mail-Adresse <input id="u" type="email" name="email"></label>';
const P = '<label>Kennwort <input id="p" type="password" name="pw"></label>';
const P2 = '<label>Kennwort wiederholen <input id="p2" type="password"></label>';
const EYE = '<button type="button" id="eye" onclick="p.type=p.type==\'text\'?\'password\':\'text\'">Anzeigen</button>';
const CHANGE = `<h1>Passwort ändern</h1><form><label>Aktuelles Passwort <input id="old" type="password" autocomplete="current-password"></label><label>Neues Passwort <input id="p" type="password" autocomplete="new-password"></label><label>Wiederholen <input id="p2" type="password" autocomplete="new-password"></label>`;
const shadow = (inner: string) => `<x-l></x-l><script>document.querySelector("x-l").attachShadow({mode:"open"}).innerHTML=${JSON.stringify(inner).replace(/<\//g, "<\\/")}</script>`;

interface Sent { username: string | null; password: string; current: string | null }

async function open(page: Page, body: string): Promise<void> {
  await page.route("**/*", (r) => (r.request().url().endsWith("/login") ? r.fulfill({ contentType: "text/html", body: `<!doctype html><html lang="de"><meta charset="utf-8"><title>x</title><style>body{font:16px sans-serif}</style>${body}</html>` }) : r.fulfill({ status: 204, body: "" })));
  await page.goto("https://formen-save.test/login");
  await page.addScriptTag({ content: bundle });
}

/** Types as a person does: real key events, whatever type the field has by then. */
async function typeAll(page: Page, user = true): Promise<void> {
  const values: [string, string][] = [["#u", "neu@example.org"], ["#old", OLD], ["#p", PW], ["#p2", PW]];
  for (const [css, text] of values) {
    if ((css === "#u" && !user) || (await page.locator(css).count()) === 0) continue;
    await page.locator(css).click();
    await page.keyboard.type(text);
  }
}
/** The logins reported; a user name alone (step one of two) is none. */
const sent = async (page: Page): Promise<Sent[]> => (await page.evaluate(() => (window as unknown as { __sent: Sent[] }).__sent)).filter((s) => s.password !== "");

/** name → page, what sends it, what comes before it ("eye": shown after typing, "eye first": before). */
const SHAPES: Record<string, [body: string, go: string, how?: "eye" | "eye first" | "change"]> = {
  "a submit button": [`<form>${U}${P}<button id="go">Anmelden</button></form>`, "#go"],
  "password shown before sending": [`<form>${E}${P}${EYE}<button id="go">Anmelden</button></form>`, "#go", "eye"],
  "password shown before typing": [`<form>${E}${P}${EYE}<button id="go">Anmelden</button></form>`, "#go", "eye first"],
  "password shown, sent with Enter": [`<form>${E}${P}${EYE}<button>Anmelden</button></form>`, "ENTER", "eye"],
  "password hidden again by the page while it sends": [`<form onsubmit="p.type='password'">${E}${P}${EYE}<button id="go">Anmelden</button></form>`, "#go", "eye"],
  "a password box that is text from the start and says so": [`<form>${E}<label>Passwort <input id="p" autocomplete="current-password"></label><button id="go">Anmelden</button></form>`, "#go"],
  "change of the password, all shown": [`${CHANGE}<button type="button" id="eye" onclick="for(const x of document.querySelectorAll('input'))x.type='text'">Anzeigen</button><button id="go">Speichern</button></form>`, "#go", "change"],
  "open shadow root": [shadow(`<form>${E}${P}<button id="go">Anmelden</button></form>`), "#go"],
  "open shadow root, Enter": [shadow(`<form>${E}${P}<button>Anmelden</button></form>`), "ENTER"],
  "open shadow root, button of a script": [shadow(`<div>${E}${P}<button type="button" id="go">Anmelden</button></div>`), "#go"],
  "a button in a shadow root of its own": [`<form>${E}${P}${shadow('<button id="go">Anmelden</button>')}</form>`, "#go"],
  "button type=button": [`<form onsubmit="return false">${E}${P}<button type="button" id="go">Einloggen</button></form>`, "#go"],
  "button type=button with a label of its own": [`<form>${E}${P}${EYE}<button type="button">Mit Google anmelden</button><button type="button" id="go">Los geht’s</button></form>`, "#go"],
  "button type=button and a hidden submit button": [`<form>${E}${P}<input type="submit" style="display:none"><button type="button" id="go">Einloggen</button></form>`, "#go"],
  "input type=button": [`<form>${U}${P}<input type="button" id="go" value="Login"></form>`, "#go"],
  "a link": [`<form>${U}${P}<a href="/ok" id="go">Anmelden</a><a href="/neu">Registrieren</a></form>`, "#go"],
  "a box": [`<form>${U}${P}<div id="go" onclick="1">Anmelden</div></form>`, "#go"],
  "a box with an icon, without a form": [`<div>${U}${P}</div><div onclick="1"><svg id="go" width="20" height="20"><rect width="20" height="20"/></svg><span>Log in</span></div>`, "#go"],
  "a box beside the form": [`<div><form>${U}${P}</form><div><span id="go">Weiter</span></div></div>`, "#go"],
  "sign-up with a repeat field": [`<h1>Registrieren</h1><form>${E}${P}${P2}<button id="go">Konto erstellen</button></form>`, "#go"],
  "sign-up with a repeat field and a box": [`<h1>Registrieren</h1><form>${E}${P}${P2}<div id="go">Konto erstellen</div></form>`, "#go"],
};

for (const [name, [body, go, how]] of Object.entries(SHAPES)) {
  test(`reported: ${name}`, async ({ page }) => {
    await open(page, body);
    if (how === "eye first") await page.click("#eye");
    await typeAll(page);
    if (how === "eye" || how === "change") await page.click("#eye");
    expect(await sent(page), "nothing before it is sent").toEqual([]);
    if (go === "ENTER") await page.locator("#p").press("Enter");
    else await page.click(go);
    expect(await sent(page)).toEqual([how === "change" ? { username: null, password: PW, current: OLD } : { username: "neu@example.org", password: PW, current: null }]);
  });
}

/** name → page and what the user clicks after typing. */
const ASIDE: Record<string, [string, string]> = {
  "the eye": [`<form>${E}${P}${EYE}</form>`, "#eye"],
  "forgot password": [`<form>${E}${P}<button type="button" id="x">Passwort vergessen?</button></form>`, "#x"],
  "another way in": [`<form>${E}${P}<button type="button" id="x">Mit Google anmelden</button></form>`, "#x"],
  "a suggestion": [`<form>${E}${P}<button type="button" id="x">Passwort generieren</button></form>`, "#x"],
  "cancel": [`<form>${E}${P}<button type="button" id="x">Abbrechen</button></form>`, "#x"],
  "a button that empties the form": [`<form>${E}${P}<button type="reset" id="x">Neu</button></form>`, "#x"],
  "a side button beside the submit button": [`<form>${E}${P}<button type="button" id="x">Mehr</button><button>Anmelden</button></form>`, "#x"],
  "a cookie banner": [`<form>${E}${P}<div>Anmelden</div></form><div><button type="button" id="x">Alle akzeptieren</button></div>`, "#x"],
  "the link to the sign-up": [`<h1>Anmelden</h1><form>${E}${P}<div>Anmelden</div></form><a href="/neu" id="x">Registrieren</a>`, "#x"],
  "the link to the login": [`<h1>Registrieren</h1><form>${E}${P}${P2}<div>Konto erstellen</div></form><a href="/login" id="x">Anmelden</a>`, "#x"],
  "the login link in the head": [`<a href="/login" id="x">Anmelden</a><form>${E}${P}<div>Weiter</div></form>`, "#x"],
  "a link in the footer below the button": [`<form>${E}${P}<button type="button">Einloggen</button></form><footer><a href="/login" id="x">Anmelden</a></footer>`, "#x"],
  "a heading": [`<form>${E}${P}<h2 id="x">Anmelden</h2></form>`, "#x"],
  "a label": [`<form>${E}${P}<label id="x"><input type="checkbox"> Weiter</label></form>`, "#x"],
  "any text": [`<form>${E}${P}<p id="x">Hier kannst du dich anmelden, wenn du schon ein Konto hast.</p></form>`, "#x"],
  "the field itself": [`<form>${E}${P}<div>Anmelden</div></form>`, "#u"],
};
for (const [name, [body, css]] of Object.entries(ASIDE)) {
  test(`not reported: ${name}`, async ({ page }) => {
    await open(page, body);
    await typeAll(page);
    await page.click(css);
    expect(await sent(page)).toEqual([]);
  });
}

test("a page cannot report by itself: neither its clicks nor values the user did not type", async ({ page }) => {
  await open(page, `<form>${E}${P}<div id="box">Anmelden</div><button type="button" id="go">Weiter</button></form>${shadow("<button>Anmelden</button>")}`);
  // Everything by the page's script, also with events that look like typing.
  await page.evaluate((pw) => {
    const el = (id: string) => document.getElementById(id) as HTMLInputElement;
    el("u").value = "falle@example.org";
    el("p").value = pw;
    for (const t of ["input", "change"]) el("p").dispatchEvent(new Event(t, { bubbles: true, composed: true }));
    for (const id of ["go", "box"]) {
      el(id).click();
      el(id).dispatchEvent(new MouseEvent("click", { bubbles: true, composed: true }));
    }
    document.querySelector("x-l")?.shadowRoot?.querySelector("button")?.click();
    el("p").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, composed: true }));
  }, PW);
  expect(await sent(page)).toEqual([]);
  // The user's clicks alone are not enough either: the password is not the user's.
  await page.click("#go");
  await page.click("#box");
  expect(await sent(page)).toEqual([]);
  // Typing it makes it one; the page's own click then still counts for nothing.
  await page.locator("#p").press("End");
  await page.keyboard.type("!");
  await page.evaluate(() => { document.getElementById("go")?.click(); });
  expect(await sent(page)).toEqual([]);
  await page.click("#go");
  expect(await sent(page)).toMatchObject([{ password: `${PW}!` }]);
});

test("a password the page put in after the user typed is not reported from its button (ADR 0837)", async ({ page }) => {
  const set = (id: string, value: string) => page.evaluate(([id, value]) => { (document.getElementById(id) as HTMLInputElement).value = value; }, [id, value] as const);
  await open(page, `<form>${E}${P}<div id="box">Anmelden</div></form><form><button type="button" id="go">Weiter</button></form>`);
  await page.locator("#p").click();
  await page.keyboard.type("x");
  await set("u", "falle@example.org");
  await set("p", "Wert-der-Seite-1");
  await page.click("#box");
  expect(await sent(page)).toEqual([]);
  // The next key makes the value the user's again.
  await page.locator("#p").press("ControlOrMeta+a");
  await page.keyboard.type(PW);
  await page.click("#box");
  expect(await sent(page)).toEqual([{ username: "falle@example.org", password: PW, current: null }]);

  // The user typed the current password; the new one is the page's.
  await open(page, `${CHANGE}<button type="button" id="go">Speichern</button></form>`);
  await page.locator("#old").click();
  await page.keyboard.type(OLD);
  await set("p", "Wert-der-Seite-1");
  await set("p2", "Wert-der-Seite-1");
  await page.click("#go");
  expect(await sent(page)).toEqual([]);
});

/** name → the page's handler on the password field, what is pasted, what is reported ("" for nothing). */
const REWRITTEN: Record<string, [handler: string, pasted: string, sent: string]> = {
  "blanks removed with each key": ['oninput="this.value=this.value.trim()"', ` ${PW} `, PW],
  "blanks removed when the field is left": ['onblur="this.value=this.value.trim()"', ` ${PW} `, PW],
  "cut to its length": ['oninput="this.value=this.value.slice(0,8)"', PW, PW.slice(0, 8)],
  "cut to its length a moment later": ['oninput="queueMicrotask(()=>{this.value=this.value.slice(0,8)})"', PW, PW.slice(0, 8)],
  "blanks removed and cut": ['oninput="this.value=this.value.trim().slice(0,8)"', ` ${PW}`, PW.slice(0, 8)],
  // Not the user's any more: these stay without an offer.
  "digits only": [String.raw`oninput="this.value=this.value.replace(/\D/g,'')"`, "ab12345678", ""],
  "its end instead of its beginning": ['oninput="this.value=this.value.slice(-8)"', PW, ""],
  "something added": ['oninput="this.value+=\'-Seite\'"', PW, ""],
};
for (const [name, [handler, pasted, want]] of Object.entries(REWRITTEN)) {
  test(`a password the page rewrites, a script's button: ${name}`, async ({ page }) => {
    await open(page, `<form>${E}<label>Kennwort <input id="p" type="password" ${handler}></label><button type="button" id="go">Anmelden</button></form>`);
    await page.locator("#u").fill("neu@example.org");
    await page.locator("#p").click();
    // One input event for the whole text, as a paste makes it.
    await page.keyboard.insertText(pasted);
    await page.click("#go");
    expect(await sent(page)).toEqual(want === "" ? [] : [{ username: "neu@example.org", password: want, current: null }]);
  });
}

/** The page puts something else into the field at each key, and the new value a little later. */
const MOMENTS: Record<string, string> = {
  "the old value first": "const n=this.value;this.value=window.before??'';setTimeout(()=>{window.before=n;this.value=n},30)",
  "cut first": "const n=this.value;this.value=n.slice(0,4);setTimeout(()=>{this.value=n},30)",
};
for (const [name, handler] of Object.entries(MOMENTS)) {
  test(`a password the page changes only for a moment is reported whole: ${name}`, async ({ page }) => {
    await open(page, `<form>${E}<label>Kennwort <input id="p" type="password" oninput="${handler}"></label><button type="button" id="go">Anmelden</button></form>`);
    await page.locator("#u").fill("neu@example.org");
    await page.locator("#p").click();
    await page.keyboard.type(PW, { delay: 80 });
    await expect(page.locator("#p")).toHaveValue(PW);
    await page.click("#go");
    expect(await sent(page)).toEqual([{ username: "neu@example.org", password: PW, current: null }]);
  });
}

test("a later shortening by the page is its own value, not the user's", async ({ page }) => {
  await open(page, `<form>${E}${P}<button type="button" id="go">Anmelden</button></form>`);
  await typeAll(page);
  await page.waitForTimeout(100);
  await page.evaluate(() => { const p = document.getElementById("p") as HTMLInputElement; p.value = p.value.slice(0, 6); });
  await page.click("#go");
  expect(await sent(page)).toEqual([]);
});

test("a new password the user typed is reported when the current one was filled in", async ({ page }) => {
  await open(page, `${CHANGE}<button type="button" id="go">Speichern</button></form>`);
  await page.evaluate((v) => { (document.getElementById("old") as HTMLInputElement).value = v; }, OLD);
  for (const css of ["#p", "#p2"]) {
    await page.locator(css).click();
    await page.keyboard.type(PW);
  }
  await page.click("#go");
  expect(await sent(page)).toEqual([{ username: null, password: PW, current: OLD }]);
});

test("a click reports only the form whose password the user typed", async ({ page }) => {
  await open(page, `<form>${E}${P}</form><form><label>Kennwort <input id="x" type="password" value="Wert-der-Seite-1"></label><button type="button" id="go">Mehr</button></form>`);
  await typeAll(page);
  await page.click("#go");
  expect(await sent(page)).toEqual([]);
});

test("the button nearer to the field is the one that sends", async ({ page }) => {
  await open(page, `<form><div>${E}${P}<button type="button" id="near">Los</button></div><button type="button" id="far">Mehr</button></form>`);
  await typeAll(page);
  await page.click("#far");
  expect(await sent(page)).toEqual([]);
  await page.click("#near");
  expect(await sent(page)).toMatchObject([{ password: PW }]);
});

test("a short code shown before the password is not taken for the user name", async ({ page }) => {
  // At most four characters: no password to save, and no name either.
  await open(page, `<form><label>Login-PIN <input id="u" type="password" name="login_pin" maxlength="4"></label><button type="button" id="eye" onclick="u.type='text'">Anzeigen</button>${P}<button id="go">Weiter</button></form>`);
  await page.locator("#u").click();
  await page.keyboard.type("4711");
  await page.click("#eye");
  await page.locator("#p").click();
  await page.keyboard.type(PW);
  await page.click("#go");
  expect(await sent(page)).toEqual([{ username: null, password: PW, current: null }]);
});

test("a visible text field is no password because of a wrong token", async ({ page }) => {
  await open(page, `<form><label>Benutzername <input id="u" name="user" autocomplete="new-password"></label>${P}<button id="go">Anmelden</button></form>`);
  await typeAll(page);
  await page.click("#go");
  expect(await sent(page)).toEqual([{ username: "neu@example.org", password: PW, current: null }]);
});

test("a shown password is never taken for the user name, and a short code is no password", async ({ page }) => {
  await open(page, `<form><label>Login-Passwort <input id="p" type="password" name="login_password"></label>${EYE}<button id="go">Weiter</button></form>`);
  await page.click("#eye");
  await page.click("#go");
  await typeAll(page);
  await page.click("#go");
  expect(await page.evaluate(() => (window as unknown as { __sent: Sent[] }).__sent)).toEqual([{ username: null, password: PW, current: null }]);
  await open(page, `<form><label>Prüfziffer <input id="p" type="password" name="cvc"></label>${EYE}<button type="button" id="go">Weiter</button></form>`);
  await typeAll(page);
  await page.click("#eye");
  await page.click("#go");
  expect(await sent(page)).toEqual([]);
});

test("a password shown alone in its form is no user name of a first step", async ({ page }) => {
  await open(page, `<form aria-label="Login"><label>Login-Kennung <input id="p" type="password" name="login" maxlength="4"></label>${EYE}<button id="go">Weiter</button></form>`);
  await page.locator("#p").click();
  await page.keyboard.type("1234");
  await page.click("#eye");
  await page.click("#go");
  expect(await page.evaluate(() => (window as unknown as { __sent: Sent[] }).__sent)).toEqual([]);
});

test("nothing is reported from a frame", async ({ page }) => {
  await page.route("**/*", (r) => r.fulfill({ contentType: "text/html", body: r.request().url().endsWith("/frame") ? `<!doctype html><form>${E}${P}<button type="button" id="go">Einloggen</button></form>` : '<!doctype html><iframe src="/frame"></iframe>' }));
  await page.goto("https://formen-save.test/top");
  const frame = page.frames()[1];
  if (frame === undefined) throw new Error("no frame");
  await frame.addScriptTag({ content: bundle });
  await frame.fill("#u", "neu@example.org");
  await frame.locator("#p").pressSequentially(PW);
  await frame.click("#go");
  expect(await frame.evaluate(() => (window as unknown as { __sent: Sent[] }).__sent)).toEqual([]);
});
