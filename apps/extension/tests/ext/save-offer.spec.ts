// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Logins typed by hand and sent, in Komfort mode, on sites of the test, in
// both browsers and on either client: what the popup offers, wherever the
// login ends (ADR 0781). An offer names the site it came from and is saved
// for that site only.
// Needs the build with PR_DEV_HOSTS=1 (host permission for the test sites).

import { click, devHosts, jump, reloadPage, send, waitFor, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";
import { PW, unlockedVault, type World } from "./daily-world";
import { addLogin, openTab, serve, STORED, valuesIn, type Pages, type Sites } from "./sites";

const SHOP = "www.laden-save.test";
const LOGIN = "konto.laden-save.test";
const BANK = "www.bank-save.test";
const HOSTS = [SHOP, LOGIN, BANK];
test.use({ extSites: HOSTS.join(","), extLocale: "en-US" });
test.setTimeout(150_000);
test.skip(({ extBrowser }) => !devHosts(extBrowser), "build with PR_DEV_HOSTS=1 only");

const form = (to: string) => `<!doctype html><title>Login</title><form action="${to}"><label>E-mail <input id="u" autocomplete="username"></label><label>Password <input id="p" type="password" autocomplete="current-password"></label><button>Sign in</button></form>`;
let sites: Sites;
let w: World | undefined;
const pages: Pages = {};
const O = (host: string) => sites.origin(host);

test.beforeEach(async ({ driver: d }) => {
  for (const h of HOSTS) pages[h] = { body: `<!doctype html><title>${h}</title><h1>Welcome</h1>` };
  sites = await serve(pages);
  for (const h of HOSTS) pages[`${h}/login`] = { body: form("/in") };
  // Shapes a script sends (ADR 0824): the password made visible, a shadow root, a box as the button.
  const E = '<label>E-mail <input id="u" type="email" name="email"></label><label>Password <input id="p" type="password" name="pw"></label>';
  pages[`${SHOP}/shown`] = { body: `<!doctype html><title>Login</title><form action="/in">${E}<button type="button" class="eye" onclick="p.type='text'">Show</button><button class="go">Sign in</button></form>` };
  pages[`${SHOP}/box`] = { body: `<!doctype html><title>Login</title><form>${E}<div class="go" onclick="location='/in'">Sign in</div></form>` };
  pages[`${SHOP}/script`] = { body: `<!doctype html><title>Login</title><form>${E}<button type="button" class="go" onclick="location='/in'">Sign in</button></form>` };
  pages[`${SHOP}/shadow`] = { body: `<!doctype html><title>Login</title><x-l></x-l><script>document.querySelector("x-l").attachShadow({mode:"open"}).innerHTML=${JSON.stringify(`<form action="/in">${E}<button class="go">Sign in</button></form>`).replace(/<\//g, "<\\/")}</script>` };
  // This login ends on the shop's main host.
  pages[`${LOGIN}/moves`] = { body: form("/go") };
  pages[`${LOGIN}/go`] = { body: `<!doctype html><script>location.replace(${JSON.stringify(`${O(SHOP)}/home`)})</script>` };
  w = await unlockedVault(d);
  expect(await send(d, "mode.set", { mode: "comfort" })).toMatchObject({ ok: true });
});
test.afterEach(async () => {
  // Runs also for a skipped test, which has started nothing.
  (sites as Sites | undefined)?.close();
  await w?.end();
  w = undefined;
});

/** Types into the form at `url` in the active web tab as a user does, sends it and waits for the page `end`. */
async function submit(d: ExtDriver, url: string, values: Record<string, string>, end: string, tab?: number, clicks: readonly string[] = ["button"]): Promise<number> {
  const id = await show(d, url, tab);
  await act(d, url, values, clicks);
  await expect.poll(() => tabUrl(d, id), { timeout: 15_000 }).toContain(end);
  return id;
}
/** Opens `url` beside the popup page; its tab. */
async function show(d: ExtDriver, url: string, tab?: number): Promise<number> {
  // Offers are read and answered in the popup, the other tab.
  if (!(await d.evaluate(() => location.pathname, null)).endsWith("popup.html")) await d.open("popup.html");
  const id = await openTab(d, url, tab);
  // The capture script comes with document_idle.
  await new Promise((ok) => setTimeout(ok, 400));
  return id;
}
/** Types and clicks in the web tab at `url` as a user does. */
async function act(d: ExtDriver, url: string, values: Record<string, string>, clicks: readonly string[]): Promise<void> {
  const m = d.marionette;
  if (m === undefined) {
    const page = d.page?.context().pages().find((x) => x.url() === url);
    if (page === undefined) throw new Error(`no tab ${url}`);
    for (const [k, v] of Object.entries(values)) await page.fill(k, v);
    for (const css of clicks) await page.click(css);
  } else {
    const own = (await m.command("WebDriver:GetWindowHandle")) as string;
    for (const handle of (await m.command("WebDriver:GetWindowHandles")) as string[]) {
      await m.command("WebDriver:SwitchToWindow", { handle, focus: false });
      if ((await m.command("WebDriver:GetCurrentURL")) === url) break;
    }
    // Also in the page's one open shadow root.
    const element = async (css: string) =>
      Object.values((await m.command("WebDriver:ExecuteScript", { script: "const s = arguments[0]; return document.querySelector(s) ?? document.querySelector('x-l').shadowRoot.querySelector(s);", args: [css] })) as Record<string, string>)[0];
    for (const [k, v] of Object.entries(values)) await m.command("WebDriver:ElementSendKeys", { id: await element(k), text: v });
    for (const css of clicks) await m.command("WebDriver:ElementClick", { id: await element(css) });
    await m.command("WebDriver:SwitchToWindow", { handle: own, focus: false });
  }
}
const tabUrl = (d: ExtDriver, id: number) =>
  d.evaluate(async (id) => {
    const g = globalThis as unknown as Record<"browser" | "chrome", { tabs: { get(id: number): Promise<{ url?: string }> } } | undefined>;
    return (await (g.browser ?? g.chrome)?.tabs.get(id))?.url ?? "";
  }, id);

interface Offer { kind: string; id?: string; username?: string; from: { origin: string; here: boolean }; item?: { name: string }; reused?: { item: { name: string }; current: string }[] }
interface Shown { offer: Offer | undefined; more: number; hits: string[] }
async function popup(d: ExtDriver): Promise<Shown> {
  const v = (await send(d, "popup.open", {})).value as { save?: Offer | null; saveMore: number; hits: { name: string }[] };
  return { offer: v.save ?? undefined, more: v.saveMore, hits: v.hits.map((x) => x.name) };
}
/** Loads the popup page anew beside the active web tab and waits for the card about `origin`. */
async function card(d: ExtDriver, origin: string): Promise<string> {
  await reloadPage(d);
  await shown(d, origin);
  return d.evaluate(() => (document.querySelector(".pr-prompt") as HTMLElement).innerText, null);
}
const shown = (d: ExtDriver, origin: string) => waitFor(d, (o) => document.querySelector(`.pr-prompt [data-offer-site="${o}"]`) !== null, origin);
async function answer(d: ExtDriver, label: string): Promise<void> {
  await new Promise((ok) => setTimeout(ok, 900)); // answer guard
  await click(d, ".pr-prompt button", label);
}
/** Address, user name and password of every stored login of the test's sites. */
async function stored(d: ExtDriver): Promise<string[]> {
  const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name", tag: undefined, template: undefined } })).value as { id: string; host?: string }[];
  const out: string[] = [];
  for (const { id } of list.filter((x) => x.host?.endsWith("-save.test") === true)) {
    const { item } = (await send(d, "vault.get", { id })).value as { item: { uris: { uri: string }[]; fields: { kind: string; value: { value?: string; handle?: string } }[] } };
    const of = async (kind: string) => {
      const v = item.fields.find((f) => f.kind === kind)?.value;
      return v?.handle === undefined ? v?.value : (await send(d, "vault.reveal", { handle: v.handle })).value;
    };
    out.push([item.uris.map((u) => u.uri).join(","), await of("username"), await of("password")].join(" "));
  }
  return out.sort();
}
const waiting = async (d: ExtDriver) => ((await send(d, "app.state", {})).value as { saveWaiting: boolean }).saveWaiting;

test("a login that ends on another host is offered there, names its site and is saved for that site only", async ({ driver: d }) => {
  await submit(d, `${O(LOGIN)}/moves`, { "#u": "mara@example.test", "#p": "Typed-By-Hand-1" }, "/home");
  expect(await popup(d)).toMatchObject({ offer: { kind: "save", username: "mara@example.test", from: { origin: O(LOGIN), here: false } }, more: 0 });
  const text = await card(d, O(LOGIN));
  expect(text).toContain("It is saved only for the site where you entered it.");
  expect(text.replace(/\s+/g, "")).toContain(LOGIN);
  await answer(d, "Save");
  await expect.poll(() => stored(d)).toEqual([`${O(LOGIN)} mara@example.test Typed-By-Hand-1`]);
  expect(await waiting(d)).toBe(false);
  // The open page is still a different site for the new item: no hit, nothing to fill without a question.
  expect((await popup(d)).hits).toEqual([]);
});

test("two sign-ins before the popup opens: the open page's comes first, the other follows, each for its site", async ({ driver: d }) => {
  const first = await submit(d, `${O(SHOP)}/login`, { "#u": "mara@shop", "#p": "Shop-1-pass" }, "/in");
  await submit(d, `${O(BANK)}/login`, { "#u": "mara@bank", "#p": "Bank-1-pass" }, "/in");
  expect(await popup(d)).toMatchObject({ offer: { username: "mara@bank", from: { origin: O(BANK), here: true } }, more: 1 });
  await openTab(d, `${O(SHOP)}/back`, first);
  expect(await popup(d)).toMatchObject({ offer: { username: "mara@shop", from: { origin: O(SHOP), here: true } }, more: 1 });
  expect(await card(d, O(SHOP))).toContain("One more login is waiting for your answer.");
  await answer(d, "Save");
  // The second card must not be answered by a second quick click.
  await shown(d, O(BANK));
  await click(d, ".pr-prompt button", "Not now");
  expect(await waiting(d)).toBe(true);
  await answer(d, "Save");
  await expect.poll(() => stored(d)).toEqual([`${O(BANK)} mara@bank Bank-1-pass`, `${O(SHOP)} mara@shop Shop-1-pass`]);
});

test("an offer of another site never touches the open page's item and does not hide it", async ({ driver: d }) => {
  await addLogin(d, "Shop", O(SHOP)); // user "mara", password STORED
  await submit(d, `${O(LOGIN)}/moves`, { "#u": "mara", "#p": "Another-2-pass" }, "/home");
  // The same user name on another host of the site: a new login, no update (spec/protocol.md 13).
  expect(await popup(d)).toMatchObject({ offer: { kind: "save", from: { origin: O(LOGIN) } }, hits: ["Shop"] });
  await card(d, O(LOGIN));
  await waitFor(d, () => document.querySelector("[role=option][aria-selected=true]")?.textContent.includes("Shop") === true, null);
  await answer(d, "Save");
  await expect.poll(() => stored(d)).toEqual([`${O(LOGIN)} mara Another-2-pass`, `${O(SHOP)} mara ${STORED}`].sort());
});

test("a stored password typed on a copy that then opens the real site: the card warns and names the copy", async ({ driver: d }) => {
  await addLogin(d, "Bank", O(BANK));
  pages[`${LOGIN}/go`] = { body: `<!doctype html><script>location.replace(${JSON.stringify(`${O(BANK)}/home`)})</script>` };
  await submit(d, `${O(LOGIN)}/moves`, { "#u": "mara", "#p": STORED }, "/home");
  expect(await popup(d)).toMatchObject({ offer: { kind: "save", from: { origin: O(LOGIN), here: false }, reused: [{ item: { name: "Bank" } }] }, hits: ["Bank"] });
  const text = await card(d, O(LOGIN));
  expect(text).toContain("This password belongs to another site.");
  expect(text).not.toContain("This page");
});

test("'never for this site' answered elsewhere is about the login's site; a lock drops all offers", async ({ driver: d }) => {
  const tab = await submit(d, `${O(LOGIN)}/moves`, { "#u": "mara", "#p": "Never-3-pass" }, "/home");
  await card(d, O(LOGIN));
  await answer(d, "Never for this site");
  await waitFor(d, (h) => document.querySelector(".pr-thread")?.textContent.includes(h) === true, LOGIN);
  await submit(d, `${O(LOGIN)}/moves`, { "#u": "mara", "#p": "Never-3-pass" }, "/home", tab);
  expect(await waiting(d)).toBe(false);
  // The site of the open page still asks.
  await submit(d, `${O(SHOP)}/login`, { "#u": "mara", "#p": "Shop-3-pass" }, "/in", tab);
  await submit(d, `${O(BANK)}/login`, { "#u": "mara", "#p": "Bank-3-pass" }, "/in", tab);
  expect(await popup(d)).toMatchObject({ offer: { from: { origin: O(BANK) } }, more: 1 });
  await send(d, "lock.lock", {});
  expect(await waiting(d)).toBe(false);
});

test("a change-password form updates the right one of two accounts; a two-step login keeps its user name", async ({ driver: d }) => {
  const ids: string[] = [];
  for (const [name, user, password] of [["Anna", "anna", "Anna-Old-1"], ["Bert", "bert", "Bert-Old-1"]] as const) {
    const id = await addLogin(d, name, O(SHOP));
    const { item } = (await send(d, "vault.get", { id })).value as { item: { revision: number; fields: { fieldId: string; kind: string; label: string }[] } };
    const fields = item.fields.map((f) => ({ fieldId: f.fieldId, kind: f.kind, label: f.label, section: undefined, sensitive: f.kind === "password", value: { kind: "set", value: f.kind === "password" ? password : user } }));
    expect(await send(d, "vault.update", { id, revision: item.revision, draft: { template: "login", name, fields, uris: [{ uri: O(SHOP), matchMode: "host" }], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined } })).toMatchObject({ ok: true });
    ids.push(id);
  }
  pages[`${SHOP}/pw`] = { body: `<!doctype html><form action="/in"><label>Current password<input id="c" type="password" autocomplete="current-password"></label><label>New password<input id="n" type="password" autocomplete="new-password"></label><label>Repeat new password<input id="r" type="password" autocomplete="new-password"></label><button>Change password</button></form>` };
  const tab = await submit(d, `${O(SHOP)}/pw`, { "#c": "Bert-Old-1", "#n": "Bert-New-2", "#r": "Bert-New-2" }, "/in");
  // Offered as an update of Bert also from another site's page.
  await openTab(d, `${O(BANK)}/`, tab);
  const { offer } = await popup(d);
  expect(offer).toMatchObject({ kind: "update", item: { name: "Bert" }, from: { origin: O(SHOP), here: false } });
  expect(await send(d, "save.answer", { id: offer?.id, answer: "save" })).toMatchObject({ ok: true });
  expect(await stored(d)).toEqual([`${O(SHOP)} anna Anna-Old-1`, `${O(SHOP)} bert Bert-New-2`]);

  pages[`${BANK}/1`] = { body: `<!doctype html><form action="/2"><label>E-mail<input id="u" type="email" autocomplete="username"></label><button>Next</button></form>` };
  pages[`${BANK}/2`] = { body: `<!doctype html><form action="/in"><p>mara@example.test</p><label>Password<input id="p" type="password" autocomplete="current-password"></label><button>Sign in</button></form>` };
  await submit(d, `${O(BANK)}/1`, { "#u": "mara@example.test" }, "/2", tab);
  await submit(d, `${O(BANK)}/2`, { "#p": "Two-Step-1" }, "/in", tab);
  expect(await popup(d)).toMatchObject({ offer: { kind: "save", username: "mara@example.test", from: { origin: O(BANK) } } });
});

test("'never for this site' drops every login of that site that waits", async ({ driver: d }) => {
  const tab = await submit(d, `${O(LOGIN)}/login`, { "#u": "mara", "#p": "First-4-pass" }, "/in");
  await submit(d, `${O(LOGIN)}/login`, { "#u": "jonas", "#p": "Second-4-pass" }, "/in", tab);
  expect(await popup(d)).toMatchObject({ offer: { username: "jonas" }, more: 1 });
  await card(d, O(LOGIN));
  await answer(d, "Never for this site");
  await expect.poll(() => waiting(d)).toBe(false);
  expect((await popup(d)).offer).toBeUndefined();
});

test("the item to update was deleted meanwhile: the password is offered as a new login and saved", async ({ driver: d }) => {
  const id = await addLogin(d, "Shop", O(SHOP));
  await submit(d, `${O(SHOP)}/login`, { "#u": "mara", "#p": "Changed-5-pass" }, "/in");
  expect(await popup(d)).toMatchObject({ offer: { kind: "update", item: { name: "Shop" } } });
  // The popup may not delete; the vault page may.
  await d.open("vault.html");
  expect(await send(d, "vault.trash", { id })).toMatchObject({ ok: true });
  expect(await send(d, "vault.deleteForever", { id })).toMatchObject({ ok: true });
  await d.open("popup.html");
  const { offer } = await popup(d);
  expect(offer).toMatchObject({ kind: "save", username: "mara", from: { origin: O(SHOP) } });
  expect(await send(d, "save.answer", { id: offer?.id, answer: "save" })).toMatchObject({ ok: true });
  expect(await stored(d)).toEqual([`${O(SHOP)} mara Changed-5-pass`]);
});

test("the vault locks on its own: no submitted password stays", async ({ driver: d }) => {
  await submit(d, `${O(SHOP)}/login`, { "#u": "mara", "#p": "Idle-6-pass" }, "/in");
  expect(await waiting(d)).toBe(true);
  // As after a sleep of the machine; less than the time a login may wait.
  await jump(d, 120_000);
  expect((await send(d, "app.state", {})).value).toMatchObject({ status: { lock: "locked" }, lockedBy: "idle", saveWaiting: false });
  if (w === undefined) return; // the demo's master password is not this test's matter
  expect(await send(d, "lock.password", { password: PW })).toMatchObject({ ok: true });
  expect((await popup(d)).offer).toBeUndefined();
});

for (const [shape, clicks] of Object.entries({ shown: [".eye", ".go"], box: [".go"], script: [".go"], shadow: [".go"] })) {
  test(`a login on a page of the shape "${shape}" is offered with its user name, for its own site`, async ({ driver: d }) => {
    await submit(d, `${O(SHOP)}/${shape}`, { "#u": "mara@example.test", "#p": "Typed-By-Hand-1" }, "/in", undefined, clicks);
    expect(await popup(d)).toMatchObject({ offer: { kind: "save", username: "mara@example.test", from: { origin: O(SHOP), here: true } }, more: 0 });
  });
}

test("the page's own show button leaves what was filled and typed (ADR 0837)", async ({ driver: d }) => {
  const id = await addLogin(d, "Shop", O(SHOP));
  const url = `${O(SHOP)}/shown`;
  const tab = await show(d, url);
  const values = async () => [...(await valuesIn(d, tab, "#u")), ...(await valuesIn(d, tab, "#p"))];
  expect(await send(d, "fill.item", { id, confirm: "none", page: { origin: O(SHOP), tabId: tab } })).toMatchObject({ value: { outcome: "filled" } });
  const [user = "", ...rest] = await values();
  expect(rest).toEqual([STORED]);
  await act(d, url, { "#u": "x" }, [".eye"]);
  await new Promise((ok) => setTimeout(ok, 300));
  const after = await values();
  expect(after[1]).toBe(STORED);
  expect(after[0]).toContain("x");
  expect(after[0]).not.toBe(user);
});
