// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// What must never get a stored password, in the built extension in both
// browsers (ADR 0715, ADR 0716, ADR 0717): the wrong page, the wrong
// frame, a sandboxed document; and what the popup's questions must say.
// Needs the build with PR_DEV_HOSTS=1 (host permission for the test sites).

import { click, devHosts, fill, send, waitFor, waitReady, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";
import { addLogin, LOGIN, openTab, serve, STORED, valuesIn, type Pages, type Sites } from "./sites";

const HOSTS = ["firma-fill.test", "www.firma-fill.test", "login.firma-fill.test", "partner-fill.test", "mallory-fill.test", "alice.github.io", "mallory.github.io"];
test.use({ extSites: HOSTS.join(",") });

const frame = (src: string, attrs = "") => `<iframe src="${src}" style="width:400px;height:200px" ${attrs}></iframe>`;

let sites: Sites;
let stop: (() => void) | undefined; // unset when the tests are skipped
const pages: Pages = {};
// Asked before the browser starts: the fixture would open one for nothing.
test.skip(({ extBrowser }) => !devHosts(extBrowser), "build with PR_DEV_HOSTS=1 only");
test.beforeEach(async ({ driver: d }) => {
  for (const h of HOSTS) pages[h] = { body: LOGIN };
  sites = await serve(pages);
  stop = () => { sites.close(); };
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
});
test.afterEach(() => {
  stop?.();
  stop = undefined;
});

const O = (host: string) => sites.origin(host);
const fillItem = (d: ExtDriver, id: string, confirm: string, origin: string, tabId: number, more = {}) => send(d, "fill.item", { id, confirm, page: { origin, tabId }, ...more });

/** The popup page as it shows the web tab `url`; the web tab is the active one. */
async function popupFor(d: ExtDriver, url: string): Promise<number> {
  await d.open("popup.html");
  const tab = await openTab(d, url);
  await d.evaluate(() => { location.reload(); }, null).catch(() => undefined);
  await waitFor(d, (h) => document.querySelector(".pr-popup__host")?.textContent.includes(h) === true, new URL(url).hostname, 30000);
  return tab;
}
const hosts = (d: ExtDriver) => d.evaluate(() => (document.querySelector(".pr-confirm__hosts") as HTMLElement).innerText.replace(/\s+/g, ""), null);
/** Finds the entry by its name and clicks it. */
async function pick(d: ExtDriver, name: string): Promise<void> {
  await fill(d, "[role=combobox]", name);
  await waitFor(d, (n) => Array.from(document.querySelectorAll<HTMLElement>("[role=option]")).some((e) => e.innerText.includes(n)), name);
  await click(d, "[role=option]", name);
}
/** The question is open and knows the client's own classification. */
async function ask(d: ExtDriver, name: string, kind: "related" | "unrelated"): Promise<void> {
  await pick(d, name);
  await waitFor(d, (k) => document.querySelector(`.pr-confirm--${k}`) !== null, kind);
  await new Promise((ok) => setTimeout(ok, 900)); // answer guard
}

test("a confirmed fill reaches the page it was given for", async ({ driver: d }) => {
  await addLogin(d, "Firma", O("www.firma-fill.test"));
  const tab = await popupFor(d, `${O("login.firma-fill.test")}/`);
  await ask(d, "Firma", "related");
  expect(await hosts(d)).toContain("login.firma-fill.test");
  await click(d, ".pr-confirm__actions button");
  await expect.poll(() => valuesIn(d, tab, "#p")).toEqual([STORED]);
});

for (const [kind, host] of [["related", "login.firma-fill.test"], ["unrelated", "partner-fill.test"]] as const) {
  test(`a confirmation for a page (${kind}) does not fill another one the tab went to`, async ({ driver: d }) => {
    await addLogin(d, "Firma", O("www.firma-fill.test"));
    const tab = await popupFor(d, `${O(host)}/`);
    await ask(d, "Firma", kind);
    await openTab(d, `${O("mallory-fill.test")}/`, tab);
    await click(d, ".pr-confirm__actions button");
    // The popup says so and shows the new page.
    await waitFor(d, () => document.querySelector(".pr-popup__host")?.textContent.includes("mallory-fill") === true, null, 30000);
    expect(await d.evaluate(() => document.querySelector(".pr-confirm") === null, null)).toBe(true);
    expect(await d.evaluate(() => document.body.innerText, null)).toContain("zeigt inzwischen eine andere Seite");
    expect(await valuesIn(d, tab, "#p")).toEqual([""]);
  });
}

test("remember, save and generate-and-save refuse a page that is gone too", async ({ driver: d }) => {
  const id = await addLogin(d, "Firma", O("www.firma-fill.test"));
  await d.open("popup.html");
  const tab = await openTab(d, `${O("mallory-fill.test")}/`);
  const page = { origin: O("login.firma-fill.test"), tabId: tab };
  const options = { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, easyToType: false };
  expect(await send(d, "fill.remember", { id, page })).toMatchObject({ ok: false, failure: { code: "pageChanged" } });
  expect(await send(d, "gen.save", { password: "Gen-Pass-123456", page })).toMatchObject({ ok: false, failure: { code: "pageChanged" } });
  expect(await send(d, "gen.fillAndSave", { options, page })).toMatchObject({ value: { outcome: "pageChanged" } });
  // The same address in another tab is another page as well.
  expect(await fillItem(d, id, "unrelated", O("mallory-fill.test"), tab + 1000)).toMatchObject({ value: { outcome: "pageChanged" } });
  expect(await valuesIn(d, tab, "#p")).toEqual([""]);
});

test("a document sandboxed by its CSP is not filled", async ({ driver: d }) => {
  pages["firma-fill.test/upload.html"] = { body: LOGIN, headers: { "content-security-policy": "sandbox allow-scripts allow-forms" } };
  const id = await addLogin(d, "Firma", O("firma-fill.test"));
  await d.open("popup.html");
  const tab = await openTab(d, `${O("firma-fill.test")}/upload.html`);
  expect(await fillItem(d, id, "none", O("firma-fill.test"), tab)).toMatchObject({ value: { outcome: "refused" } });
  expect(await valuesIn(d, tab, "#p")).toEqual([""]);
});

test("a login frame is compared with the item itself, and only that frame is filled", async ({ driver: d }) => {
  const ads = O("mallory-fill.test");
  pages["firma-fill.test"] = { body: `<!doctype html><h1>Forum</h1>${frame(`${ads}/l`)}${frame(`${O("partner-fill.test")}/`)}${frame(`${ads}/s`, 'sandbox="allow-scripts"')}` };
  const id = await addLogin(d, "Firma", O("firma-fill.test"));
  const other = await addLogin(d, "Rahmen", ads);
  const tab = await popupFor(d, `${O("firma-fill.test")}/`);
  await pick(d, "Firma");
  await waitFor(d, () => document.querySelector(".pr-confirm--unrelated .pr-confirm__hosts") !== null, null);
  const shown = await hosts(d);
  expect(shown).toContain("mallory-fill.test");
  expect(shown).toContain("firma-fill.test");
  expect(await fillItem(d, id, "none", O("firma-fill.test"), tab, { frameOrigin: ads })).toMatchObject({ value: { outcome: "needsConfirm" } });
  expect(await valuesIn(d, tab, "#p")).toEqual(["", "", ""]);
  // The frame's own item needs no more than the question about the frame.
  expect(await fillItem(d, other, "none", O("firma-fill.test"), tab, { frameOrigin: ads })).toMatchObject({ value: { outcome: "filled" } });
  expect((await valuesIn(d, tab, "#p")).sort()).toEqual(["", "", STORED]);
});

test("a form may post to its own site, not to a neighbour below a public suffix", async ({ driver: d }) => {
  const form = (to: string) => ({ body: LOGIN.replace('action="/s"', `action="${to}/s"`) });
  pages["www.firma-fill.test"] = form(O("login.firma-fill.test"));
  pages["alice.github.io"] = form(O("mallory.github.io"));
  const own = await addLogin(d, "Firma", O("www.firma-fill.test"));
  const alice = await addLogin(d, "Alice", O("alice.github.io"));
  await d.open("popup.html");
  const tab = await openTab(d, `${O("alice.github.io")}/`);
  expect(await fillItem(d, alice, "none", O("alice.github.io"), tab)).toMatchObject({ value: { outcome: "refused" } });
  expect(await valuesIn(d, tab, "#p")).toEqual([""]);
  await openTab(d, `${O("www.firma-fill.test")}/`, tab);
  expect(await fillItem(d, own, "none", O("www.firma-fill.test"), tab)).toMatchObject({ value: { outcome: "filled" } });
  expect(await valuesIn(d, tab, "#p")).toEqual([STORED]);
});

test("a form that posts to its own site without encryption is refused", async ({ driver: d }) => {
  const target = O("login.firma-fill.test").replace("https:", "http:");
  pages["www.firma-fill.test"] = { body: LOGIN.replace('action="/s"', `action="${target}/s"`) };
  const id = await addLogin(d, "Firma", O("www.firma-fill.test"));
  await d.open("popup.html");
  const tab = await openTab(d, `${O("www.firma-fill.test")}/`);
  expect(await fillItem(d, id, "unrelated", O("www.firma-fill.test"), tab)).toMatchObject({ value: { outcome: "refused" } });
  expect(await valuesIn(d, tab, "#p")).toEqual([""]);
});

test("an http frame in an https page is refused, whatever was confirmed", async ({ driver: d }) => {
  const inner = O("partner-fill.test").replace("https:", "http:");
  pages["firma-fill.test"] = { body: `<!doctype html>${frame(`${inner}/`)}` };
  const id = await addLogin(d, "Rahmen", inner);
  await d.open("popup.html");
  const tab = await openTab(d, `${O("firma-fill.test")}/`);
  expect(await fillItem(d, id, "unrelated", O("firma-fill.test"), tab, { frameOrigin: inner })).toMatchObject({ value: { outcome: "refused" } });
});

test("a form that may want a new password is asked about", async ({ driver: d }) => {
  pages["firma-fill.test"] = { body: LOGIN.replace('type="password"', 'type="password" autocomplete="new-password"').replace("Anmelden", "Weiter") };
  await addLogin(d, "Firma", O("firma-fill.test"));
  const tab = await popupFor(d, `${O("firma-fill.test")}/`);
  await pick(d, "Firma");
  await waitFor(d, () => document.querySelector(".pr-confirm")?.textContent.includes("Ist das eine Anmeldung?") === true, null);
  expect(await valuesIn(d, tab, "#p")).toEqual([""]);
  await click(d, ".pr-confirm__actions button", "Als Anmeldung füllen");
  await expect.poll(() => valuesIn(d, tab, "#p")).toEqual([STORED]);
});

const FORM = LOGIN.slice(LOGIN.indexOf("<form"));
for (const [name, body, outcome] of [
  ["a login over a decorative layer is filled", `<div style="position:absolute;inset:0;z-index:1;background:linear-gradient(#eef,#ccf);pointer-events:none"></div><div style="position:relative;z-index:2">${FORM}</div>`, "filled"],
  ["a form that deletes the account is not", `<main><h1>Konto löschen</h1><div class="card"><form action="/settings"><input id="p" name="password" type="password"><button>Endgültig löschen</button></form></div></main>`, "destructive"],
  ["a form that focuses its own field to delete the account is not", `<h1>Konto löschen</h1><form action="/settings"><input id="p" name="password" type="password" autofocus><button>Konto löschen</button></form>`, "destructive"],
  ["a form whose label speaks of deleting the account is not", `<form><label>Enter your password to delete your account <input id="p" name="password" type="password"></label><button>Confirm</button></form>`, "destructive"],
  ["a login without a form, with clear buttons, is filled", `<h1>Login</h1><div><input name="email" type="email"><button type="button" aria-label="Eingabe löschen">×</button></div><div><input id="p" name="pw" type="password"><button type="button" aria-label="Eingabe löschen"></button></div><button>Anmelden</button>`, "filled"],
  ["a login in a dialog with a close button is filled", `<form><button type="button" aria-label="Close"></button><h2>Log in</h2><input name="email" type="email"><input id="p" name="pw" type="password"><button type="button">Continue</button></form>`, "filled"],
  ["a login marked as new with a reset button is filled", `<h1>Login</h1><form action="/login"><input name="email" type="email"><input id="p" name="pw" type="password" autocomplete="new-password"><button>Anmelden</button><button type="button">Passwort zurücksetzen</button></form>`, "filled"],
  ["a form 'Register' is not", `<h1>Register</h1><form action="/register"><input name="email" type="email"><input id="p" name="password" type="password"><button>Register</button><button type="button">Sign in with Google</button></form>`, "noForm"],
  ["a form under 'Create your Acme account' is not", `<h1>Create your Acme account</h1><form action="/users"><input name="email" type="email"><input id="p" name="password" type="password"><button>Continue</button></form>`, "needsForm"],
  ["'Jetzt anmelden' for a new customer is not", `<h1>Neues Kundenkonto</h1><h2>Zugangsdaten</h2><form action="/kunde"><input name="email" type="email"><input id="p" name="password" type="password"><button>Jetzt anmelden</button></form>`, "needsForm"],
  ["a registration with a social sign-in button is not", `<h1>Create your account</h1><form action="/users"><input name="email" type="email"><input id="p" name="password" type="password"><button>Create account</button><button type="button">Sign in with Google</button></form>`, "noForm"],
] as const) {
  test(`without a question, ${name}`, async ({ driver: d }) => {
    pages["firma-fill.test"] = { body: `<!doctype html><meta charset="utf-8">${body}` };
    const id = await addLogin(d, "Firma", O("firma-fill.test"));
    await d.open("popup.html");
    const tab = await openTab(d, `${O("firma-fill.test")}/`);
    expect(await fillItem(d, id, "none", O("firma-fill.test"), tab)).toMatchObject({ value: { outcome } });
    expect(await valuesIn(d, tab, "#p")).toEqual([outcome === "filled" ? STORED : ""]);
  });
}

test("the question tells two origins apart when only the port differs", async ({ driver: d }) => {
  await addLogin(d, "Kellerserver", "https://firma-fill.test");
  await popupFor(d, `${O("firma-fill.test")}/`);
  await ask(d, "Kellerserver", "unrelated");
  expect(await hosts(d)).toContain(`:${String(sites.port)}`);
});

test("an http item on its own http page fills after the warning about http", async ({ driver: d }) => {
  const plain = await serve({ "127.0.0.1": { body: LOGIN } }, false);
  try {
    await addLogin(d, "Router", plain.origin("127.0.0.1"));
    const tab = await popupFor(d, `${plain.origin("127.0.0.1")}/`);
    await ask(d, "Router", "unrelated");
    expect(await d.evaluate(() => document.querySelector(".pr-confirm__title")?.textContent, null)).toContain("unverschlüsselt");
    expect(await valuesIn(d, tab, "#p")).toEqual([""]);
    await click(d, ".pr-confirm__actions button");
    await expect.poll(() => valuesIn(d, tab, "#p")).toEqual([STORED]);
  } finally {
    plain.close();
  }
});

test("match modes prefix and regex are hits on their pages", async ({ driver: d }) => {
  await addLogin(d, "Prefix", `${O("firma-fill.test")}/app`, "prefix");
  await addLogin(d, "Regex", `^${O("firma-fill.test").replaceAll(".", "\\.")}/app/.*$`, "regex");
  await d.open("popup.html");
  const tab = await openTab(d, `${O("firma-fill.test")}/app/login`);
  const hits = async () => ((await send(d, "popup.open", {})).value as { hits: { name: string }[] }).hits.map((h) => h.name).sort();
  expect(await hits()).toEqual(["Prefix", "Regex"]);
  await openTab(d, `${O("firma-fill.test")}/application`, tab);
  expect(await hits()).toEqual([]);
});

test("the save card warns when the password belongs to another site", async ({ driver: d }) => {
  await addLogin(d, "Hausbank", "https://bank-review.test");
  const url = "https://bank-revlew.test/";
  await send(d, "demo.page", { url });
  await send(d, "demo.capture", { url, username: "mara", password: STORED });
  await d.open("popup.html");
  await waitFor(d, () => document.querySelector(".pr-prompt__reuse") !== null, null);
  const text = await d.evaluate(() => (document.querySelector(".pr-prompt") as HTMLElement).innerText, null);
  expect(text).toContain("Hausbank");
  expect(text.replace(/\s+/g, "")).toContain("bank-review.test");
  expect(await d.evaluate(() => document.querySelectorAll(".pr-prompt .pr-button--filled").length, null)).toBe(0);
  // Another password: no warning, and the main answer is back.
  await d.open("vault.html");
  await send(d, "demo.capture", { url, username: "mara", password: "something-else" });
  await d.open("popup.html");
  await waitReady(d);
  await waitFor(d, () => document.querySelector(".pr-prompt .pr-button--filled") !== null, null);
  expect(await d.evaluate(() => document.querySelector(".pr-prompt__reuse") === null, null)).toBe(true);
});
