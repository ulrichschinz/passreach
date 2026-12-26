// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Single checks of the background, each on its own: every test here fails
// when the one check it names is taken out. The other specs drive whole
// flows, where a second line of defence hides a missing first one.

import { expect, test } from "@playwright/test";
import { CAPTURE_MS } from "../../src/shared/limits";
import { Background } from "./background";

let b: Background;
async function start(browser: "chromium" | "firefox" = "chromium"): Promise<void> {
  b = new Background(browser);
  await b.start();
  await b.unlocked();
}
test.afterEach(async () => {
  await b.stop();
});

/** A page's script that finds a login form's fields `has` and fills what it gets for them. */
const form = (...has: ("username" | "password")[]) => (m: Record<string, unknown>) => ({ username: has.includes("username") && m["username"] !== undefined, password: has.includes("password") && m["password"] !== undefined });
const filled = () => b.commands.filter((c) => c.message["kind"] === "fill.do").map((c) => [c.message["origin"], c.message["password"]]);
/** Lets everything the background started run to its end. */
const settle = () => new Promise((ok) => setTimeout(ok, 150));

// --- Filling ------------------------------------------------------------

test("the item of a login's first step is not carried to another site", async () => {
  await start();
  const id = await b.login("First", "https://one.test/", "mara", "SECRET-one");
  await b.login("Second", "https://two.test/", "mara", "SECRET-two");
  b.answer = form("username");
  b.tab = { id: 7, url: "https://one.test/user" };
  // Confirmed for a page it does not belong to: that word counts there only.
  expect(await b.value("popup", "fill.item", { id, confirm: "unrelated", page: { origin: "https://one.test", tabId: 7 } })).toMatchObject({ outcome: "filled", password: false });
  b.commands.length = 0;
  b.answer = form("password");
  b.tab = { id: 7, url: "https://two.test/password" };
  b.press("fill-login");
  await expect.poll(filled).toEqual([["https://two.test", "SECRET-two"]]);
});

test("the item of a login's first step is carried to the next one on the same site", async () => {
  await start();
  const id = await b.login("Other", "https://other.test/", "mara", "SECRET-other");
  b.answer = form("username");
  b.tab = { id: 7, url: "https://one.test/user" };
  await b.value("popup", "fill.item", { id, confirm: "unrelated", page: { origin: "https://one.test", tabId: 7 } });
  b.commands.length = 0;
  b.answer = form("password");
  b.press("fill-login");
  await expect.poll(filled).toEqual([["https://one.test", "SECRET-other"]]);
});

for (const command of ["fill-login", "fill-password", "generate-password"]) {
  test(`the shortcut ${command} does nothing on a plain-http page, not even after a confirmed first step`, async () => {
    await start();
    const id = await b.login("Plain", "http://plain.test/", "mara", "SECRET-plain");
    b.answer = form("username");
    b.tab = { id: 7, url: "http://plain.test/user" };
    expect(await b.value("popup", "fill.item", { id, confirm: "unrelated", page: { origin: "http://plain.test", tabId: 7 } })).toMatchObject({ outcome: "filled" });
    b.commands.length = 0;
    b.press(command);
    await settle();
    expect(b.commands).toEqual([]);
    // The same keys on an https page do something: the shortcut itself works.
    await b.login("Safe", "https://safe.test/", "mara", "SECRET-safe");
    b.tab = { id: 8, url: "https://safe.test/user" };
    b.press(command);
    await expect.poll(() => b.commands.length).toBe(1);
  });
}

test("a page whose address carries user info is no page to fill", async () => {
  await start();
  const id = await b.login("Bank", "https://bank.test/", "mara", "SECRET-bank");
  b.answer = form("username", "password");
  const page = { origin: "https://bank.test", tabId: 7 };
  for (const url of ["https://mara@bank.test/", "https://mara:x@bank.test/", "https://:x@bank.test/"]) {
    b.tab = { id: 7, url };
    expect((await b.value<{ page?: unknown }>("popup", "popup.open")).page, url).toBeUndefined();
    expect(await b.value("popup", "fill.item", { id, confirm: "unrelated", page }), url).toMatchObject({ outcome: "pageChanged" });
    b.press("fill-login");
    await settle();
    expect(b.commands, url).toEqual([]);
  }
  b.tab = { id: 7, url: "https://bank.test/" };
  expect(await b.value("popup", "fill.item", { id, confirm: "none", page })).toMatchObject({ outcome: "filled" });
});

// --- Submitted logins ---------------------------------------------------

const waiting = async () => (await b.value<{ saveWaiting: boolean }>("vault", "app.state")).saveWaiting;
const capture = (url: string, tab: number, frame: number, username: string | null, password: string) => b.send(b.content(url, tab, frame), "save.capture", { username, password, current: null });

test("a login reported by a frame is not offered", async () => {
  await start();
  expect(await capture("https://one.test/login", 7, 3, "mara", "Typed-1")).toEqual({ ok: true, value: null });
  expect(await waiting()).toBe(false);
  expect(await capture("https://one.test/login", 7, 0, "mara", "Typed-1")).toEqual({ ok: true, value: null });
  expect(await waiting()).toBe(true);
});

test("the user name of a login's first step stays with its site", async () => {
  await start();
  b.tab = { id: 7, url: "https://two.test/" };
  const offered = async () => (await b.value<{ save?: { username?: string } }>("popup", "popup.open")).save;
  await capture("https://one.test/user", 7, 0, "mara@one", "");
  await capture("https://two.test/password", 7, 0, null, "Typed-2");
  expect(await offered()).toMatchObject({ kind: "save", from: { origin: "https://two.test" } });
  expect((await offered())?.username).toBeUndefined();
  await capture("https://two.test/user", 7, 0, "mara@two", "");
  await capture("https://two.test/password", 7, 0, null, "Typed-3");
  expect(await offered()).toMatchObject({ kind: "save", username: "mara@two" });
});

test("the user name of a login's first step is forgotten after its time", async () => {
  await start();
  b.tab = { id: 7, url: "https://one.test/" };
  const now = Date.now;
  let ahead = 0;
  Date.now = () => now() + ahead;
  try {
    for (const [wait, username] of [[CAPTURE_MS - 10_000, "mara@one"], [CAPTURE_MS + 1000, undefined]] as const) {
      await capture("https://one.test/user", 7, 0, "mara@one", "");
      ahead += wait;
      await capture("https://one.test/password", 7, 0, null, `Typed-${String(wait)}`);
      // A clock that jumps locks the vault; what was submitted since then still waits.
      await b.value("vault", "lock.password", { password: "correct horse battery staple" });
      const { save } = await b.value<{ save?: { kind: string; username?: string } }>("popup", "popup.open");
      expect(save).toMatchObject({ kind: "save" });
      expect(save?.username, String(wait)).toBe(username);
    }
  } finally {
    Date.now = now;
  }
});

// --- The lock -----------------------------------------------------------

const cleared = () => (b.browser === "firefox" ? b.copies : b.offscreen.filter((m) => JSON.stringify(m).includes('"op":"clear"')).length);

for (const browser of ["chromium", "firefox"] as const) {
  for (const [how, lock] of [
    ["by the user", () => b.page("vault", "lock.lock")],
    ["with the screen", () => { b.screenLocked(); return Promise.resolve(); }],
  ] as const) {
    test(`${browser}: a lock ${how} clears a copied value and drops what waits to be saved`, async () => {
      await start(browser);
      expect(await b.value<{ until: number | null }>("popup", "clipboard.copied")).not.toEqual({ until: null });
      await capture("https://one.test/login", 7, 0, "mara", "Typed-1");
      expect(await waiting()).toBe(true);
      expect(cleared()).toBe(0);
      await lock();
      await expect.poll(cleared).toBe(1);
      expect(await b.value("vault", "app.state")).toMatchObject({ status: { lock: "locked" }, saveWaiting: false });
    });
  }
}

test("a lock the client made on its own drops what waits to be saved", async () => {
  await start();
  await capture("https://one.test/login", 7, 0, "mara", "Typed-1");
  expect(await waiting()).toBe(true);
  await b.clientLocks();
  await expect.poll(waiting).toBe(false);
});

test("a page that loads while the vault locks gets the lock, not an error", async () => {
  await start();
  for (let turns = 0; turns < 40; turns += 1) {
    await b.unlocked();
    const asked = b.value("vault", "app.state");
    for (let i = 0; i < turns; i += 1) await Promise.resolve();
    await b.clientLocks();
    await asked;
    expect(await b.value("vault", "app.state")).toMatchObject({ status: { lock: "locked" } });
  }
});

// --- The event port -----------------------------------------------------

test("only the extension's own pages get the event port", async () => {
  await start();
  const page = b.connect("events", b.own("vault"));
  const content = b.connect("events", b.content("https://one.test/", 7));
  const foreign = b.connect("events", { ...b.own("vault"), id: "other@test" });
  const other = b.connect("more", b.own("vault"));
  await b.login("New", "https://one.test/", "mara", "SECRET-new");
  await expect.poll(() => page.posted.length).toBeGreaterThan(1);
  expect(page.closed()).toBe(false);
  for (const p of [content, foreign, other]) {
    expect(p.closed()).toBe(true);
    expect(p.posted).toEqual([]);
  }
});

// --- Passkeys -----------------------------------------------------------

const SITE = "https://passkey.test";
const ask = (op: "create" | "get", more: Record<string, unknown> = {}) => ({ op, rpId: null, rpName: "Demo", userName: "mara", userHandle: op === "create" ? "AQID" : "", challenge: "CQgHBgUEAwI", uv: "preferred", credentials: [], algs: [-7], ...more });
type Outcome = { use: string; id?: string };

/** Starts a ceremony; its id, its window and the page's answer. */
async function ceremony(params: unknown): Promise<{ id: string; window: number; outcome: Promise<Outcome> }> {
  const before = b.windows.size;
  const outcome = b.send(b.content(`${SITE}/`, 7), "passkey.request", params).then((r) => r.value as Outcome);
  await expect.poll(() => b.windows.size).toBe(before + 1);
  const [window, url] = [...b.windows].at(-1) as [number, string];
  await settle();
  return { id: new URL(url).searchParams.get("id") ?? "", window, outcome };
}
const decide = (id: string, more: Record<string, unknown>) => b.page("passkey", "passkey.decide", { id, choice: "passreach", credentialId: null, itemId: null, replace: [], password: null, ...more });
/** Saves a passkey for the site; its credential id. */
async function passkey(userHandle: string): Promise<string> {
  const c = await ceremony(ask("create", { userHandle }));
  expect(await decide(c.id, {})).toMatchObject({ ok: true });
  return (await c.outcome).id ?? "";
}

test("a frame's passkey request goes to the browser", async () => {
  await start();
  expect(await b.send(b.content(`${SITE}/`, 7, 3), "passkey.request", ask("create"))).toEqual({ ok: true, value: { use: "browser" } });
  expect(b.windows.size).toBe(0);
});

test("a frame cannot end the ceremony of the page around it", async () => {
  await start();
  const c = await ceremony(ask("create"));
  await b.send(b.content(`${SITE}/`, 7, 3), "passkey.abort", {});
  expect(await decide(c.id, {})).toMatchObject({ ok: true });
  expect(await c.outcome).toMatchObject({ use: "created" });
});

test("only a passkey the site allows is offered and can be chosen", async () => {
  await start();
  const mine = await passkey("AQID");
  const other = await passkey("BAUG");
  const c = await ceremony(ask("get", { credentials: [mine] }));
  const { candidates } = await b.value<{ candidates: { credentialId: string }[] }>("passkey", "passkey.pending", { id: c.id });
  expect(candidates.map((x) => x.credentialId)).toEqual([mine]);
  expect(await decide(c.id, { credentialId: other })).toEqual({ ok: false, failure: { code: "invalid" } });
  expect(await decide(c.id, { credentialId: mine })).toMatchObject({ ok: true });
  expect(await c.outcome).toMatchObject({ use: "asserted", id: mine });
});

test("a new passkey goes only into a login that was offered for this site", async () => {
  await start();
  const mine = await b.login("Site", `${SITE}/`, "mara", "SECRET-1");
  const foreign = await b.login("Bank", "https://bank.test/", "mara", "SECRET-2");
  const c = await ceremony(ask("create"));
  // Nothing was offered yet.
  expect(await decide(c.id, { itemId: mine })).toEqual({ ok: false, failure: { code: "invalid" } });
  const { logins } = await b.value<{ logins: { itemId: string }[] }>("passkey", "passkey.pending", { id: c.id });
  expect(logins.map((x) => x.itemId)).toEqual([mine]);
  expect(await decide(c.id, { itemId: foreign })).toEqual({ ok: false, failure: { code: "invalid" } });
  expect(await decide(c.id, { itemId: mine })).toMatchObject({ ok: true });
  expect(await c.outcome).toMatchObject({ use: "created" });
});

test("closing the dialog's window ends the ceremony", async () => {
  await start();
  const c = await ceremony(ask("create"));
  b.closeWindow(c.window + 1);
  expect(await b.page("passkey", "passkey.pending", { id: c.id })).toMatchObject({ ok: true });
  b.closeWindow(c.window);
  expect(await c.outcome).toEqual({ use: "cancel" });
  expect(await decide(c.id, {})).toEqual({ ok: false, failure: { code: "invalid" } });
});
