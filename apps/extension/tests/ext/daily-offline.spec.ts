// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The pages while a change waits for the server, and an open page while the
// vault changes elsewhere (ADR 0780). On the fake client the server is
// switched off, on the real one passreachd is stopped or restored.

import { devHosts, fill, send, waitFor, type ExtDriver } from "./driver";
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

test("after a restore the status line says that the server waits for the other devices", async ({ driver: d }) => {
  // Without the isolation marks around a number.
  const line = () => d.evaluate(() => (document.querySelector(".pr-thread__state")?.textContent ?? "").replace(/[\u2068\u2069]/g, ""), null);
  if (w === undefined) {
    // The fake client sets the state directly.
    await send(d, "demo.trust", { trust: { kind: "restoring" } });
    await expect.poll(line).toMatch(/^Server restored, waiting for your other devices/);
    await send(d, "demo.trust", { trust: { kind: "ok" } });
    return;
  }
  const restore = w.backup();
  await create(d, "AfterBackup");
  await expect.poll(() => pending(d), { timeout: 15_000 }).toBe(0);
  await restore();
  await create(d, "Waits");
  await expect.poll(line, { timeout: 30_000 }).toBe("Server restored, waiting for your other devices — 1 change waits here");
  // The other device has not connected: both pages open all the same.
  expect([await opened(d, "vault.html"), await opened(d, "popup.html")]).toEqual(["items", "list"]);
  expect(await line()).toContain("Server restored");
  w.cli(["sync"]);
  await expect.poll(async () => { await send(d, "sync.now", {}); return pending(d); }, { timeout: 60_000 }).toBe(0);
  expect(await line()).toBe("connected");
  w.cli(["sync"]);
  expect(w.names()).toEqual(["AfterBackup", "Waits"]);
});
