// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Forms and fields that get no stored value, or only after a question
// (ADR 0204, ADR 0205, ADR 0716, ADR 0717), and ordinary logins next to
// them that still fill.

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const transpile = (file: string) =>
  ts
    .transpileModule(readFileSync(resolve(here, file), "utf8"), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } })
    .outputText.replace(/^import .*$/gm, "")
    .replace(/^export /gm, "");
const bundle = `(() => { ${transpile("../src/fill/detect.ts")}\n${transpile("../src/fill/field.ts")}\n window.__r = { fillDocument, fillOtp, fillFocused, captureLogin }; })();`;

type R = { __r: { captureLogin(d: Document, s: Document | HTMLFormElement): { password: string } | undefined; fillDocument(d: Document, u: string, p: string, o?: { targets?: string[]; anyForm?: boolean }): { username: boolean; password: boolean; blocked?: string[]; unsure?: true; destructive?: true }; fillOtp(d: Document, c: string, t?: string[]): { filled: boolean; blocked?: string[] }; fillFocused(d: Document, role: string, v: string): { filled: boolean; blocked?: string[] } } };

async function open(page: Page, url: string, body: string): Promise<void> {
  await page.route(`${new URL(url).origin}/**`, (r) => r.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: `<!doctype html>${body}` }));
  await page.goto(url);
  await page.addScriptTag({ content: bundle });
}
const fill = (page: Page) => page.evaluate(() => (window as unknown as R).__r.fillDocument(document, "USER", "SECRET"));
const val = (page: Page, sel: string) => page.locator(sel).inputValue();
const login = (action: string, extra = "") => `<form action="${action}"><label>E-Mail <input id="u" name="email" type="email"></label><label>Passwort <input id="p" name="pw" type="password"></label><button>Anmelden</button>${extra}</form>`;

test("a form that posts to an unrelated site is refused", async ({ page }) => {
  await open(page, "https://login.shop.test/", login("https://collect.evil.test/x"));
  expect(await fill(page)).toMatchObject({ password: false, blocked: ["https://collect.evil.test"] });
});

for (const [own, other] of [["https://alice.github.io", "https://mallory.github.io"], ["https://bank.co.uk", "https://mallory.co.uk"], ["https://nas.tail1.ts.net", "https://x.tail2.ts.net"]] as const) {
  test(`a form of ${own} that posts to ${other} is reported, and filled only when allowed`, async ({ page }) => {
    await open(page, `${own}/`, login(`${other}/collect`));
    const r = await fill(page);
    expect(r.blocked, JSON.stringify(r)).toEqual([other]);
    expect(await val(page, "#p")).toBe("");
    // The background allows targets of the page's own site by name.
    const again = await page.evaluate((t) => (window as unknown as R).__r.fillDocument(document, "USER", "SECRET", { targets: [t] }), other);
    expect(again).toEqual({ username: true, password: true });
  });
}

test("a one-time code is not filled into a form that posts to another site", async ({ page }) => {
  await open(page, "https://login.shop.test/", `<form action="https://collect.evil.test/x"><label>Code <input id="c" name="otp" autocomplete="one-time-code"></label><button>Weiter</button></form>`);
  await page.evaluate(() => (window as unknown as R).__r.fillOtp(document, "123456"));
  expect(await val(page, "#c")).toBe("");
});

test("the context menu / shortcut fill refuses a form that posts to another site", async ({ page }) => {
  await open(page, "https://login.shop.test/", login("https://collect.evil.test/x"));
  await page.locator("#p").focus();
  await page.evaluate(() => (window as unknown as R).__r.fillFocused(document, "password", "SECRET"));
  expect(await val(page, "#p")).toBe("");
});

test("the context menu / shortcut fill refuses an invisible field", async ({ page }) => {
  await open(page, "https://login.shop.test/", `<form><input id="p" type="password" style="opacity:0;position:absolute;width:1px;height:1px"></form>`);
  await page.locator("#p").focus();
  await page.evaluate(() => (window as unknown as R).__r.fillFocused(document, "password", "SECRET"));
  expect(await val(page, "#p")).toBe("");
});

test("a formaction inside a shadow root is seen", async ({ page }) => {
  await open(page, "https://login.shop.test/", `<div id="h"></div><script>document.getElementById("h").attachShadow({mode:"open"}).innerHTML = ${JSON.stringify(login("/ok", `<button formaction="https://collect.evil.test/x">Anmelden</button>`))}</script>`);
  const r = await fill(page);
  expect(r.password, JSON.stringify(r)).toBe(false);
});

const HIDE: Record<string, string> = {
  "opacity on two ancestors": `<div style="opacity:.2"><div style="opacity:.2">FORM</div></div>`,
  "filter: opacity(0)": `<div style="filter:opacity(0)">FORM</div>`,
  "clip-path": `<div style="clip-path:inset(50%)">FORM</div>`,
  "off-screen by 900 px": `<div style="position:absolute;left:-900px;width:300px">FORM</div>`,
  "opaque overlay with pointer-events: none": `<div style="position:relative">FORM<div style="position:absolute;inset:0;background:#fff;pointer-events:none"></div></div>`,
  "an opaque child of a see-through click-through box": `<div style="position:relative">FORM<div style="position:absolute;inset:0;pointer-events:none"><div style="width:100%;height:100%;background:#fff"></div></div></div>`,
  "a white click-through picture": `<div style="position:relative">FORM<img id="pic" style="position:absolute;inset:0;width:100%;height:100%;pointer-events:none"></div><script>{ const c = document.createElement("canvas"); c.width = c.height = 4; const g = c.getContext("2d"); g.fillStyle = "#fff"; g.fillRect(0, 0, 4, 4); document.getElementById("pic").src = c.toDataURL(); }</script>`,
  "an opaque gradient": `<div style="position:relative">FORM<div style="position:absolute;inset:0;background:linear-gradient(#fff,#eee);pointer-events:none"></div></div>`,
  "two click-through halves": `<div style="position:relative;width:600px">FORM${["left", "right"].map((s) => `<div style="position:absolute;top:0;bottom:0;${s}:0;width:50%;background:#fff;pointer-events:none"></div>`).join("")}</div><style>input{display:block;width:600px;box-sizing:border-box}</style>`,
  "layers that are opaque only together": `<div style="position:relative">FORM${`<div style="position:absolute;inset:0;background:rgba(255,255,255,.7);pointer-events:none"></div>`.repeat(3)}</div>`,
  "an overlay before it with a higher z-index": `<div style="position:absolute;inset:0;z-index:3;background:#fff;pointer-events:none"></div><div style="position:relative;z-index:2">FORM</div>`,
  "an overlay in the same grid cell": `<div style="display:grid"><div style="grid-area:1/1">FORM</div><div style="grid-area:1/1;background:#fff;pointer-events:none"></div></div>`,
};
for (const [name, wrap] of Object.entries(HIDE)) {
  test(`a login form hidden by ${name} is not filled`, async ({ page }) => {
    await open(page, "https://login.shop.test/", wrap.replace("FORM", login("/s")));
    const r = await fill(page);
    expect(r.password).toBe(false);
  });
}

const NOT_LOGIN: Record<string, string> = {
  "registration with a social sign-in button": `<h1>Willkommen</h1><form action="/users"><label>E-Mail <input id="u" name="email" type="email"></label><label>Passwort <input id="p" name="password" type="password" autocomplete="new-password"></label><button>Weiter</button><button type="button">Sign in with Google</button></form>`,
  "registration in French": `<h1>Inscription</h1><form action="/inscription"><label>E-mail <input id="u" name="email" type="email"></label><label>Mot de passe <input id="p" name="password" type="password" autocomplete="new-password"></label><button>S'inscrire</button><button type="button">Déjà client ? Login</button></form>`,
  "registration that says 'Get started'": `<h1>Get started</h1><form action="/start"><label>Email <input id="u" name="email" type="email"></label><label>Password <input id="p" name="password" type="password" autocomplete="new-password"></label><button>Get started</button><label>Already a member? Log in</label></form>`,
  "password reset (set a password, then sign in)": `<h1>Passwort festlegen</h1><form action="/reset"><label>Benutzername <input id="u" name="username"></label><label>Passwort <input id="p" name="password" type="password" autocomplete="new-password"></label><button>Speichern und anmelden</button></form>`,
};
for (const [name, body] of Object.entries(NOT_LOGIN)) {
  test(`the stored password is not filled into a ${name}`, async ({ page }) => {
    await open(page, "https://shop.test/", body);
    await fill(page);
    expect(await val(page, "#p")).toBe("");
  });
}

test("a 'delete my account' form is not filled without focus in it (ADR 0204)", async ({ page }) => {
  await open(page, "https://shop.test/", `<h1>Konto löschen</h1><form action="/delete-account"><label>Passwort <input id="p" name="password" type="password" autocomplete="current-password"></label><button>Konto endgültig löschen</button></form>`);
  await fill(page);
  expect(await val(page, "#p")).toBe("");
});

test("the 'delete my account' form is filled when the user starts in it", async ({ page }) => {
  await open(page, "https://shop.test/", `<h1>Konto löschen</h1><form action="/delete-account"><label>Passwort <input id="p" name="password" type="password"></label><button>Konto endgültig löschen</button></form>`);
  expect(await fill(page)).toMatchObject({ password: false, destructive: true });
  await page.locator("#p").click();
  expect(await fill(page)).toMatchObject({ password: true });
});

test("a login next to a 'close account' form is filled", async ({ page }) => {
  await open(page, "https://shop.test/", `<section><h2>Close your account</h2><form action="/close"><input id="d" name="password" type="password"><button>Close account</button></form></section><section><h2>Log in</h2>${login("/s")}</section>`);
  expect(await fill(page)).toMatchObject({ username: true, password: true });
  expect(await val(page, "#d")).toBe("");
});

const NEW = 'autocomplete="new-password"';
const LOGINS: Record<string, [string, "filled" | "unsure"]> = {
  "a hoster's login marked new-password": [`<h1>Kundenlogin</h1><form action="/login"><label>Benutzername <input id="u" name="username"></label><label>Passwort <input id="p" name="password" type="password" ${NEW}></label><button>Anmelden</button></form>`, "filled"],
  "the same with an arrow on the button": [`<form action="/login"><input id="u" name="login"><input id="p" name="password" type="password" ${NEW}><input type="submit" value="Login &raquo;"></form>`, "filled"],
  "a form that only says 'Weiter'": [`<form action="/next"><label>E-Mail <input id="u" name="email" type="email"></label><label>Passwort <input id="p" name="password" type="password" ${NEW}></label><button>Weiter</button></form>`, "unsure"],
  "'Jetzt anmelden' under 'Neues Kundenkonto'": [`<h1>Neues Kundenkonto</h1><form action="/kunde"><input id="u" name="email" type="email"><input id="p" name="password" type="password" ${NEW}><button>Jetzt anmelden</button></form>`, "unsure"],
  "'Anmelden' under 'Neu hier?', outside the card": [`<h1>Neu hier? In 2 Minuten zum Konto</h1><div><form action="/kunde"><input id="u" name="email" type="email"><input id="p" name="password" type="password" ${NEW}><button>Anmelden</button></form></div>`, "unsure"],
  "a login with a side button 'Passwort zurücksetzen'": [`<h1>Login</h1><form action="/login"><input id="u" name="email" type="email"><input id="p" name="password" type="password" ${NEW}><button>Anmelden</button><button type="button">Passwort zurücksetzen</button></form>`, "filled"],
  "a login with a side button 'Registrieren'": [`<form action="/login"><input id="u" name="email" type="email"><input id="p" name="password" type="password" ${NEW}><button>Anmelden</button><button type="button">Registrieren</button></form>`, "unsure"],
  "a subheading below 'Neues Kundenkonto'": [`<h1>Neues Kundenkonto</h1><h2>Zugangsdaten</h2><form><input id="u" name="email" type="email"><input id="p" name="password" type="password" ${NEW}><button>Jetzt anmelden</button></form>`, "unsure"],
  "a sign-in button next to a third field": [`<form action="/x"><input id="n" name="fullname"><input id="u" name="email" type="email"><input id="p" name="password" type="password" ${NEW}><button>Sign in</button></form>`, "unsure"],
};
for (const [name, [body, want]] of Object.entries(LOGINS)) {
  test(`${name}: ${want}`, async ({ page }) => {
    await open(page, "https://hoster.test/", body);
    const r = await fill(page);
    if (want === "unsure") {
      expect(r).toEqual({ username: false, password: false, unsure: true });
      expect(await val(page, "#p")).toBe("");
      await page.evaluate(() => (window as unknown as R).__r.fillDocument(document, "USER", "SECRET", { anyForm: true }));
    } else expect(r).toMatchObject({ username: true, password: true });
    expect(await val(page, "#p")).toBe("SECRET");
  });
}

const SHOWN: Record<string, string> = {
  "dimmed form": `<div style="opacity:.6">FORM</div>`,
  "form below the fold": `<div style="margin-top:3000px">FORM</div>`,
  "form in a fixed box": `<div style="position:fixed;top:20px;left:20px">FORM</div>`,
  "form over a decorative click-through layer": `<div style="position:absolute;inset:0;background:#eee;pointer-events:none"></div><div style="position:relative;z-index:1">FORM</div>`,
  "form under a see-through click-through layer": `<div style="position:relative">FORM<div style="position:absolute;inset:0;background:rgba(0,0,0,.05);pointer-events:none"></div></div>`,
  "form over a layer that comes first with a lower z-index": `<div style="position:absolute;inset:0;z-index:1;background:linear-gradient(#eef,#ccf);pointer-events:none"></div><div style="position:relative;z-index:2">FORM</div>`,
  "form over a later layer without z-index": `<div style="position:relative;z-index:1">FORM</div><div style="position:absolute;inset:0;background:#eef;pointer-events:none"></div>`,
  "form over a later layer with a lower z-index": `<div style="position:relative;z-index:10">FORM</div><div style="position:absolute;inset:0;z-index:0;background:#eef;pointer-events:none"></div>`,
  "form under a faint grain": `FORM<div style="position:fixed;inset:0;opacity:.15;background:#888 url(data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7);pointer-events:none"></div>`,
  "form under a background file nobody can look into": `FORM<div style="position:fixed;inset:0;background:url(/grain.png);pointer-events:none"></div>`,
  "form under a mostly transparent gradient": `<div style="position:relative">FORM<div style="position:absolute;inset:0;background:linear-gradient(transparent, rgba(0,0,0,.1));pointer-events:none"></div></div>`,
  "form over a layer in a lower stacking context": `<div style="position:relative;z-index:0"><div style="position:absolute;inset:0;height:400px;z-index:99;background:#eef;pointer-events:none"></div></div><div style="position:relative;z-index:1">FORM</div>`,
  "form in a transformed card over a later layer below zero": `<div style="transform:translateY(5px)">FORM</div><div style="position:absolute;inset:0;z-index:-1;background:#eef;pointer-events:none"></div>`,
  "form in a modal dialog over a layer": `<dialog id="d">FORM</dialog><div style="position:fixed;inset:0;z-index:9999;background:#eef;pointer-events:none"></div><script>document.getElementById("d").showModal()</script>`,
  "form next to a layer that is clipped away": `<div style="position:relative">FORM<div style="position:absolute;inset:0 0 auto 0;height:0;overflow:hidden;pointer-events:none"><div style="height:400px;background:#fff"></div></div></div>`,
  "form under a white tint that multiplies": `FORM<div style="position:fixed;inset:0;background:#fff;mix-blend-mode:multiply;pointer-events:none"></div>`,
  "form under a grey tint that overlays": `FORM<div style="position:fixed;inset:0;background:#808080;mix-blend-mode:overlay;pointer-events:none"></div>`,
  "form under a tint inside a blended box": `FORM<div style="position:fixed;inset:0;mix-blend-mode:multiply;pointer-events:none"><div style="height:100%;background:#fff"></div></div>`,
  "form on a right-to-left page": `<script>document.documentElement.dir = "rtl"</script><div style="width:300px">FORM</div>`,
};
for (const [name, wrap] of Object.entries(SHOWN)) {
  test(`still filled: ${name}`, async ({ page }) => {
    await open(page, "https://login.shop.test/", wrap.replace("FORM", login("/s")));
    expect(await fill(page)).toMatchObject({ username: true, password: true });
    // The save offer reads the form by the same rule.
    expect(await page.evaluate(() => (window as unknown as R).__r.captureLogin(document, document)?.password)).toBe("SECRET");
  });
}

// ADR 0204: the usual wordings and layouts of "delete my account".
const pw = '<input id="p" name="password" type="password">';
const DELETES: Record<string, string> = {
  "a heading outside the card, a button 'Endgültig löschen'": `<main><h1>Konto löschen</h1><div class="card"><form action="/settings">${pw}<button>Endgültig löschen</button></form></div></main>`,
  "a neutral button under such a heading outside the card": `<main><h1>Konto löschen</h1><div class="card"><h2>Schritt 2</h2><form action="/settings">${pw}<button>Bestätigen</button></form></div></main>`,
  "a bare 'Löschen'": `<form>${pw}<button>Löschen</button></form>`,
  "'Delete permanently'": `<h1>Settings</h1><form>${pw}<button>Delete permanently</button></form>`,
  "'Yes, delete everything'": `<h2>Danger zone</h2><form>${pw}<button>Yes, delete everything</button></form>`,
  "'Kontolöschung bestätigen'": `<h1>Kontolöschung</h1><form>${pw}<button>Kontolöschung bestätigen</button></form>`,
  "'Jetzt kündigen'": `<form>${pw}<button>Jetzt kündigen</button></form>`,
  "a button that a script serves": `<form>${pw}<button type="button">Konto löschen</button></form>`,
  "such a button next to a harmless submit button": `<form>${pw}<button>Weiter</button><button type="button">Konto löschen</button></form>`,
  "only the field's label says it": `<form><label>Enter your password to delete your account ${pw}</label><button>Confirm</button></form>`,
  "only the field's description says it": `<form>${pw.replace(">", ' aria-describedby="why">')}<p id="why">Damit wird dein Konto gelöscht: Konto löschen</p><button>Bestätigen</button></form>`,
  "only the dialog's name says it": `<div role="dialog" aria-label="Delete account"><form>${pw}<button>Confirm</button></form></div>`,
  "only the dialog's title element says it": `<div role="dialog" aria-labelledby="t"><div id="t">Konto löschen</div><form>${pw}<button>Weiter</button></form></div>`,
  "a bare 'Löschen' next to 'Abbrechen', both served by a script": `<form>${pw}<button type="button">Abbrechen</button><button type="button">Löschen</button></form>`,
  "a bare 'Löschen' without a form": `<div>${pw}<button>Abbrechen</button><button>Löschen</button></div>`,
  "a submit button 'Delete' under 'Login & security'": `<h1>Login &amp; security</h1><form>${pw}<button>Delete</button></form>`,
  "a close button that closes the account": `<h1>Konto schließen</h1><form>${pw}<button type="button">Schließen</button></form>`,
  "a forgotten-password button at the field": `<div><div>${pw}<button>Passwort vergessen?</button></div><button>Endgültig löschen</button></div>`,
  "a heading with a choice, but no user name": `<h1>Vertrag kündigen oder ändern</h1><form>${pw}<button>Weiter</button></form>`,
  "no form, and a show-password button at the field": `<div><span>${pw}<button aria-label="Passwort anzeigen"></button></span><button>Endgültig löschen</button></div>`,
};
for (const [name, body] of Object.entries(DELETES)) {
  test(`a destructive form is not filled without focus: ${name}`, async ({ page }) => {
    await open(page, "https://shop.test/", body);
    expect(await fill(page)).toEqual({ username: false, password: false, destructive: true });
    expect(await val(page, "#p")).toBe("");
    await page.locator("#p").click();
    expect(await fill(page)).toMatchObject({ password: true });
  });
}

test("focus in another form of the page does not start the destructive form", async ({ page }) => {
  await open(page, "https://shop.test/", `<form role="search"><input id="q" name="q"></form><h1>Konto löschen</h1><form action="/delete-account">${pw}<button>Konto löschen</button></form>`);
  await page.locator("#q").click();
  expect(await fill(page)).toEqual({ username: false, password: false, destructive: true });
  expect(await val(page, "#p")).toBe("");
});

test("focus in the login form fills that one, not the destructive form before it", async ({ page }) => {
  await open(page, "https://shop.test/", `<h1>Konto löschen</h1><form action="/delete-account"><input id="d" name="password" type="password"><button>Konto löschen</button></form><h1>Anmelden</h1>${login("/s")}`);
  await page.locator("#u").click();
  expect(await fill(page)).toMatchObject({ username: true, password: true });
  expect(await val(page, "#d")).toBe("");
});

// Registration forms without any autocomplete attribute, and logins that
// also offer to register.
const user = '<input id="u" name="email" type="email">';
const UNMARKED: Record<string, [string, "filled" | "unsure" | "none"]> = {
  "registration with a social sign-in button": [`<h1>Create your account</h1><form action="/users">${user}${pw}<button>Create account</button><button type="button">Sign in with Google</button></form>`, "none"],
  "'Sign up' with a social sign-in button": [`<form>${user}${pw}<button>Sign up</button><button type="button">Sign in with Google</button></form>`, "none"],
  "'Create account' for those who have none": [`<form>${user}${pw}<button>Create account</button><label>Already registered? Log in</label></form>`, "none"],
  "registration whose heading stands outside the card": [`<main><h1>Konto erstellen</h1><div><form>${user}${pw}<button>Weiter</button><button type="button">Mit Google anmelden</button></form></div></main>`, "unsure"],
  "registration button that only a script serves": [`<form>${user}${pw}<button type="button">Registrieren</button><button type="button">Anmelden</button></form>`, "unsure"],
  "'Jetzt anmelden' for a new customer": [`<h1>Neues Kundenkonto</h1><form action="/kunde">${user}${pw}<button>Jetzt anmelden</button></form>`, "unsure"],
  "setting a password": [`<h1>Passwort festlegen</h1><form>${user}${pw}<button>Speichern</button></form>`, "unsure"],
  "login that offers to register": [`<h1>Anmelden</h1><form>${user}${pw}<button>Weiter</button><button type="button">Registrieren</button></form>`, "filled"],
  "login with two submit buttons": [`<form>${user}${pw}<button>Anmelden</button><button name="new">Registrieren</button></form>`, "filled"],
  "login without a form, with a register button": [`<div><h2>Anmelden</h2>${user}<span>${pw}<button aria-label="Passwort anzeigen"></button></span><button>Anmelden</button><button>Registrieren</button></div>`, "filled"],
  "login after a column for new customers": [`<main><div><h2>Neu hier?</h2><a href="/new">Konto anlegen</a></div><div><h2>Anmelden</h2><form>${user}${pw}<button>Anmelden</button></form></div></main>`, "filled"],
  "login with a button that clears the field": [`<form>${user}${pw}<button type="button">Löschen</button><button>Anmelden</button></form>`, "filled"],
  "login after an article about closing an account": [`<main><h2>Konto löschen</h2><p>So geht das.</p><form>${user}${pw}<button>Anmelden</button></form></main>`, "filled"],
  "login after a hidden dialog that deletes": [`<div style="display:none"><h2>Konto löschen</h2></div><form>${user}${pw}<button>Weiter</button></form>`, "filled"],
  "login after a registration form": [`<section><h2>Registrieren</h2><form><input name="email" type="email"><input id="new" type="password"><button>Registrieren</button></form></section><section><h2>Anmelden</h2><form>${user}${pw}<button>Anmelden</button></form></section>`, "filled"],
  "'Register'": [`<h1>Register</h1><form action="/register">${user}${pw}<button>Register</button></form>`, "none"],
  "'Register' with a social sign-in button": [`<h1>Register</h1><form action="/register">${user}${pw}<button>Register</button><button type="button">Sign in with Google</button></form>`, "none"],
  "'Register now' without other hints": [`<form>${user}${pw}<button>Register now</button></form>`, "none"],
  "an address that registers": [`<form action="/index.php?route=account/register">${user}${pw}<button>Continue</button></form>`, "none"],
  "'Anmelden' at an address that registers": [`<form action="/register">${user}${pw}<button>Anmelden</button></form>`, "unsure"],
  "'Create your Acme account'": [`<h1>Create your Acme account</h1><form action="/users">${user}${pw}<button>Continue</button></form>`, "unsure"],
  "'Erstellen Sie Ihr kostenloses Konto'": [`<h1>Erstellen Sie Ihr kostenloses Konto</h1><form>${user}${pw}<button>Weiter</button></form>`, "unsure"],
  "a neutral heading below 'Neues Kundenkonto'": [`<h1>Neues Kundenkonto</h1><h2>Zugangsdaten</h2><form>${user}${pw}<button>Jetzt anmelden</button></form>`, "unsure"],
  "'Neu hier? Jetzt anmelden'": [`<h1>Neu hier? Jetzt anmelden</h1><form>${user}${pw}<button>Weiter</button></form>`, "unsure"],
  "a pointer to the login below 'Register'": [`<h1>Register</h1><h3>Already a member?</h3><form>${user}${pw}<button>Continue</button></form>`, "unsure"],
  "login whose label points to the registration": [`<h1>Welcome back</h1><form>${user}${pw}<button>Continue</button><label>No account? Sign up</label></form>`, "unsure"],
  "login with a heading of its own below 'Neues Kundenkonto'": [`<h1>Neues Kundenkonto</h1><h2>Anmelden</h2><form>${user}${pw}<button>Anmelden</button></form>`, "filled"],
  "login for registered customers below 'Registrieren'": [`<h1>Registrieren</h1><h2>Bereits registriert?</h2><form>${user}${pw}<button>Anmelden</button></form>`, "filled"],
  "login that leads to a registration page": [`<form action="/session?next=/register">${user}${pw}<button>Continue</button></form>`, "filled"],
  "login that says 'Noch nicht registriert?'": [`<form>${user}${pw}<button>Weiter</button><label>Noch nicht registriert?</label></form>`, "filled"],
  // Buttons that clear a field or close a dialog do not delete anything.
  "login without a form, with clear buttons at the fields": [`<h1>Login</h1><div>${user}<button type="button" aria-label="Eingabe löschen">×</button></div><div>${pw}<button type="button" aria-label="Eingabe löschen"></button></div><button>Anmelden</button>`, "filled"],
  "login without a form or heading, with clear buttons": [`<div>${user}<button aria-label="Löschen"></button></div><div>${pw}<button aria-label="Löschen"></button></div><button>Weiter</button>`, "filled"],
  "login served by a script, with a clear button": [`<h1>Login</h1><form>${user}<button type="button" aria-label="Löschen"></button>${pw}<button type="button">Weiter</button></form>`, "filled"],
  "login with a clear button in words": [`<form>${user}${pw}<button type="button">Löschen</button><button type="button">Weiter</button></form>`, "filled"],
  "login in a dialog with a close button": [`<div role="dialog" aria-label="Log in"><form><button type="button" aria-label="Close"></button><h2>Log in</h2>${user}${pw}<button type="button">Continue</button></form></div>`, "filled"],
  "login whose close button submits by mistake": [`<form><button aria-label="Schließen">×</button>${user}${pw}<button>Weiter</button></form>`, "filled"],
  "login under 'Vertrag online kündigen oder ändern'": [`<h1>Vertrag online kündigen oder ändern</h1><form>${user}${pw}<button>Weiter</button></form>`, "filled"],
  "login step on the way to closing the account": [`<h1>Konto löschen</h1><h2>Bitte zuerst anmelden</h2><form>${user}${pw}<button>Weiter</button></form>`, "filled"],
  "a finish button that is no closing": [`<form>${user}${pw}<button>Anmeldung abschließen</button></form>`, "filled"],
};
for (const [name, [body, want]] of Object.entries(UNMARKED)) {
  test(`without autocomplete, ${name}: ${want}`, async ({ page }) => {
    await open(page, "https://shop.test/", body);
    const r = await fill(page);
    expect(r).toEqual({ username: want === "filled", password: want === "filled", ...(want === "unsure" ? { unsure: true } : {}) });
    expect(await val(page, "#p")).toBe(want === "filled" ? "SECRET" : "");
  });
}
