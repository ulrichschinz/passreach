// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The pages while a change waits for the server, and an open page while the
// vault changes elsewhere (ADR 0780). On the fake client the server is
// switched off, on the real one passreachd is stopped or restored.

import { click, devHosts, eventsAsked, fill, send, silenceEvents, waitFor, waitReady, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";
import { PW, unlockedVault, type World } from "./daily-world";

test.use({ extLocale: "en-US" });
test.setTimeout(150_000);
// The real client needs the host permission for its server, and the runs on it are made with that build.
test.skip(({ extBrowser }) => !devHosts(extBrowser), "build with PR_DEV_HOSTS=1 only");

let w: World | undefined;
test.beforeEach(async ({ driver: d }) => {
  w = await unlockedVault(d);
});
test.afterEach(async () => {
  await w?.end();
  w = undefined;
});

const pause = (ms: number) => new Promise((ok) => setTimeout(ok, ms));
const create = async (d: ExtDriver, name: string) => {
  expect(await send(d, "vault.create", { draft: { template: "login", name, fields: [], uris: [], tags: [], notes: "n", favorite: false, reprompt: false, sigilOverride: undefined } })).toMatchObject({ ok: true });
};
const offline = async (d: ExtDriver) => {
  if (w === undefined) expect(await send(d, "demo.connection", { connection: "offline" })).toMatchObject({ ok: true });
  else await w.stop();
};
const pending = async (d: ExtDriver) => ((await send(d, "app.state", {})).value as { status: { pendingWrites: number } }).status.pendingWrites;
/** The status line, without the isolation marks around a number. */
const line = (d: ExtDriver) => d.evaluate(() => (document.querySelector(".pr-thread__state")?.textContent ?? "").replace(/[\u2068\u2069]/g, ""), null);
const status = async (d: ExtDriver) => ((await send(d, "app.state", {})).value as { status: { connection: string; trust: { kind: string } } }).status;
const names = async (d: ExtDriver) => ((await send(d, "vault.list", { filter: { view: "all", sort: "name", tag: undefined, template: undefined } })).value as { name: string }[]).map((x) => x.name);
const shows = (d: ExtDriver, name: string) => waitFor(d, (n) => document.querySelector("[role=listbox]")?.textContent.includes(n) === true, name);
const text = (d: ExtDriver) => d.evaluate(() => document.body.innerText, null);

/** What the page is ready with within 15 s; "" if it still says "Loading…". */
async function opened(d: ExtDriver, file: string): Promise<string> {
  await d.open(file);
  for (let i = 0; i < 150; i++) {
    const r = await d.evaluate(() => document.body.dataset["ready"] ?? "", null).catch(() => "");
    if (r !== "") return r;
    await pause(100);
  }
  return "";
}

test("popup and vault open while a change waits for an unreachable server, also after a lock", async ({ driver: d }) => {
  await offline(d);
  await create(d, "Unsent");
  await pause(1500);
  expect(await pending(d)).toBeGreaterThan(0);
  expect([await opened(d, "vault.html"), await opened(d, "popup.html")]).toEqual(["items", "list"]);
  await send(d, "lock.lock", {});
  const locked = await opened(d, "popup.html");
  if (w === undefined) return; // the demo's master password is not this test's matter
  expect(await send(d, "lock.password", { password: PW })).toMatchObject({ ok: true });
  expect([locked, await opened(d, "popup.html")]).toEqual(["lock", "list"]);
  expect(await text(d)).toContain("Unsent");
});

test("the list of an open vault page follows changes made elsewhere, and the selection stays on its item", async ({ driver: d }) => {
  expect(await opened(d, "vault.html")).toBe("items");
  if (w !== undefined) {
    expect(await text(d)).toContain("Your vault is empty");
    await pause(1500);
    w.cli(["add", "FromTheCli", "--note", "--notes", "x"]);
    await waitFor(d, () => document.body.innerText.includes("FromTheCli"), null, 20_000);
  }
  // One column: the selection is a place in the list, not the open item.
  await d.open("vault.html", { width: 480, height: 800 });
  await create(d, "Zz last");
  await waitFor(d, () => document.body.innerText.includes("Zz last"), null);
  await fill(d, "[role=combobox]", "zz");
  await waitFor(d, () => document.querySelector("[role=option][aria-selected=true]")?.textContent.includes("Zz last") === true, null);
  // Two more hits come in, sorted before and after it.
  await create(d, "Zz a");
  await create(d, "Zz b");
  await waitFor(d, () => document.querySelectorAll("[role=option]").length >= 3, null);
  await waitFor(d, () => document.querySelector("[role=option][aria-selected=true]")?.textContent.includes("Zz last") === true, null, 3000);
});

test("after a restore the status line says that the server waits for the user", async ({ driver: d }) => {
  if (w === undefined) {
    // The fake client sets the state directly.
    await send(d, "demo.trust", { trust: { kind: "restoring" } });
    await expect.poll(() => line(d)).toMatch(/^Server restored, waiting for your confirmation/);
    await send(d, "demo.trust", { trust: { kind: "ok" } });
    return;
  }
  const restore = w.backup();
  await create(d, "AfterBackup");
  await expect.poll(() => pending(d), { timeout: 15_000 }).toBe(0);
  await restore();
  await create(d, "Waits");
  await expect.poll(() => line(d), { timeout: 30_000 }).toBe("Server restored, waiting for your confirmation — 1 change waits here");
  // The other device has not connected: both pages open all the same.
  expect([await opened(d, "vault.html"), await opened(d, "popup.html")]).toEqual(["items", "list"]);
  expect(await line(d)).toContain("Server restored");
  // Now every device has connected, and the phase still waits for a person.
  try { w.cli(["sync"]); } catch { /* it waits as well */ }
  await send(d, "sync.now", {});
  expect(await line(d)).toBe("Server restored, waiting for your confirmation — 1 change waits here");
  w.cli(["after-restore", "confirm", "--yes"]);
  await expect.poll(async () => { await send(d, "sync.now", {}); return pending(d); }, { timeout: 60_000 }).toBe(0);
  await expect.poll(() => line(d)).toBe("connected");
  w.cli(["sync"]);
  expect(w.names()).toEqual(["AfterBackup", "Waits"]);
});

// The real client reports no events: what a page shows comes only from what
// the background pushes. These need a server that goes away.

test("a page opened while offline says connected once the server is back", async ({ driver: d }) => {
  test.skip(w === undefined, "real client only");
  await waitReady(d);
  await expect.poll(() => line(d)).toBe("connected");
  await pause(1500); // the live sync waits on its stream
  await w?.stop();
  expect(await send(d, "sync.now", {})).toMatchObject({ ok: false });
  await expect.poll(() => line(d)).toContain("offline");
  await d.open("vault.html");
  await waitReady(d);
  await expect.poll(() => line(d)).toContain("offline");
  await w?.start();
  await expect.poll(async () => (await send(d, "sync.now", {})).ok, { timeout: 30_000 }).toBe(true);
  expect((await status(d)).connection).toBe("online");
  await expect.poll(() => line(d)).toBe("connected");
});

test("unlocked before the network is up: the open list shows what the catch-up brings", async ({ driver: d }) => {
  test.skip(w === undefined, "real client only");
  await waitReady(d);
  await pause(1500);
  await send(d, "lock.lock", {});
  w?.cli(["add", "WhileLocked", "--note", "--notes", "x"]);
  await w?.stop();
  expect(await send(d, "lock.password", { password: PW })).toMatchObject({ ok: true });
  await waitFor(d, () => document.body.innerText.includes("Your vault is empty"), null);
  await w?.start();
  await expect.poll(() => names(d), { timeout: 60_000 }).toEqual(["WhileLocked"]);
  await shows(d, "WhileLocked");
  await expect.poll(() => line(d)).toBe("connected");
});

test("what another device saved while this one was cut off arrives without a command", async ({ driver: d }) => {
  test.skip(w === undefined, "real client only");
  await waitReady(d);
  await pause(1500);
  await w?.stop();
  // The live sync is in a longer pause when the server comes back.
  await pause(16_000);
  await w?.start();
  w?.cli(["add", "WhileAway", "--note", "--notes", "x"]);
  await expect.poll(() => names(d), { timeout: 60_000 }).toEqual(["WhileAway"]);
  await shows(d, "WhileAway");
});

test("a change made while the server was down for the restore: the line says restored, not offline", async ({ driver: d }) => {
  test.skip(w === undefined, "real client only");
  await waitReady(d);
  const restore = w?.backup();
  await w?.stop();
  await create(d, "Waits");
  await expect.poll(async () => (await status(d)).connection, { timeout: 15_000 }).toBe("offline");
  await restore?.();
  // The server answers now, and says that it was restored.
  await expect.poll(async () => JSON.stringify((await send(d, "sync.now", {})).failure), { timeout: 30_000 }).toContain("Restoring");
  expect(await status(d)).toMatchObject({ connection: "online", trust: { kind: "restoring" } });
  await expect.poll(() => line(d)).toBe("Server restored, waiting for your confirmation — 1 change waits here");
});

test("what an automatic send and what \"Sync now\" bring appears in the open list", async ({ driver: d }) => {
  test.skip(w === undefined, "real client only");
  await waitReady(d);
  // Without the event stream, which would bring the same.
  await silenceEvents(d);
  await send(d, "lock.lock", {});
  expect(await send(d, "lock.password", { password: PW })).toMatchObject({ ok: true });
  await expect.poll(() => eventsAsked(d), { timeout: 15_000 }).toBe(true);
  await waitReady(d);
  w?.cli(["add", "WithTheOutbox", "--note", "--notes", "x"]);
  await create(d, "Mine");
  await shows(d, "WithTheOutbox");
  await expect.poll(() => pending(d)).toBe(0);
  w?.cli(["add", "WithSyncNow", "--note", "--notes", "x"]);
  expect(await names(d)).not.toContain("WithSyncNow");
  expect(await send(d, "sync.now", {})).toMatchObject({ ok: true, value: { pulled: 1 } });
  await shows(d, "WithSyncNow");
});

test("tags, open conflicts and the chosen items of an open page follow changes made elsewhere", async ({ driver: d }) => {
  const note = (name: string, notes: string, tags: string[] = []) => ({ template: "note", name, fields: [], uris: [], tags, notes, favorite: false, reprompt: false, sigilOverride: undefined });
  const add = async (name: string, tags: string[] = []) => {
    const r = await send(d, "vault.create", { draft: note(name, "old", tags) });
    expect(r).toMatchObject({ ok: true });
    return (r.value as { item: { summary: { id: string }; revision: number } }).item;
  };
  expect(await opened(d, "vault.html")).toBe("items");
  await add("Aa tagged", ["zz-new-tag"]);
  // The demo vault has more tags than the first line shows.
  await waitFor(d, () => {
    const chips = document.querySelector(".pr-vault__chips");
    if (chips?.textContent.includes("zz-new-tag") === true) return true;
    [...(chips?.querySelectorAll("button") ?? [])].find((b) => b.textContent.includes("All tags"))?.click();
    return false;
  }, null);

  const twice = await add("Aa twice");
  await send(d, "vault.update", { id: twice.summary.id, revision: twice.revision, draft: note("Aa twice", "here") });
  await send(d, "vault.update", { id: twice.summary.id, revision: twice.revision, draft: note("Aa twice", "there") });
  await waitFor(d, () => document.querySelector(".pr-conflicts__items")?.textContent.includes("Aa twice") === true, null);

  const gone = await add("Aa gone");
  await shows(d, "Aa gone");
  await click(d, ".pr-vault__bulk button", "Select");
  const count = () => d.evaluate(() => (document.querySelector(".pr-vault__bulk-count")?.textContent ?? "").replace(/[\u2068\u2069]/g, ""), null);
  await expect.poll(count).toBe("0 selected");
  await click(d, "[role=option]", "Aa gone");
  await click(d, "[role=option]", "Aa twice");
  await expect.poll(count).toBe("2 selected");
  expect(await send(d, "vault.trash", { id: gone.summary.id })).toMatchObject({ ok: true });
  await expect.poll(count).toBe("1 selected");
});

test("a writing request that fails is told to the open pages too, a reading or refused one is not", async ({ driver: d }) => {
  // What it wrote before it failed is unknown.
  await d.evaluate(() => {
    const g = globalThis as unknown as { browser?: Ext; chrome?: Ext };
    interface Ext { runtime: { connect(o: { name: string }): { onMessage: { addListener(f: (m: { kind: string }) => void): void } } } }
    const count = document.body.dataset;
    count["heard"] = "0";
    (g.browser ?? g.chrome)?.runtime.connect({ name: "events" }).onMessage.addListener((m) => { if (m.kind === "items") count["heard"] = String(Number(count["heard"]) + 1); });
  }, null);
  const heard = () => d.evaluate(() => Number(document.body.dataset["heard"]), null);
  const id = "00000000000000000000000000000000";
  expect(await send(d, "vault.get", { id })).toMatchObject({ ok: false });
  expect(await send(d, "vault.trash", {})).toMatchObject({ ok: false, failure: { code: "invalid" } });
  await pause(500);
  expect(await heard()).toBe(0);
  const r = await send(d, "vault.trash", { id });
  expect(r.ok).toBe(false);
  expect(r.failure?.code).not.toBe("invalid");
  await expect.poll(heard).toBe(1);
});
