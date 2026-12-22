// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Crash safety of the extension on the REAL client (ADR 0750), in Chromium
// and Firefox: the background is stopped, or the whole browser is killed
// with SIGKILL, at varying moments while several saves are under way.
// Every save the page had seen confirmed must be there after the restart,
// once, with the server unreachable (so from this browser's store alone)
// and again after a sync.
//
// Needs what real.spec.ts needs: a build with PR_CLIENT=real PR_WASM_PKG=…
// PR_DEV_HOSTS=1, and PR_MOCK_URL and PR_MOCK_SERVER_ID of a
// `passreachd --test-control`.

import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { connect, createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { launch, send, type ExtDriver } from "./driver";
import { expect, extPort, test } from "./fixture";

const MOCK = process.env["PR_MOCK_URL"] ?? "";
const SERVER_ID = process.env["PR_MOCK_SERVER_ID"] ?? "";
const PASSWORD = "crash spec master password";

test.skip(MOCK === "" || SERVER_ID === "", "needs PR_MOCK_URL and PR_MOCK_SERVER_ID (passreachd --test-control)");

function b32(bytes: Uint8Array): string {
  const bits = Array.from(bytes, (b) => b.toString(2).padStart(8, "0")).join("");
  return (bits.match(/.{1,5}/g) ?? []).map((g) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".charAt(parseInt(g.padEnd(5, "0"), 2))).join("");
}

/** The way to the server, which the test can cut without touching other tests' server. */
class Line {
  #server: Server | undefined;
  readonly #sockets = new Set<Socket>();
  #port = 0;

  get url(): string {
    return `http://127.0.0.1:${String(this.#port)}`;
  }

  async up(): Promise<void> {
    if (this.#server !== undefined) return;
    const to = new URL(MOCK);
    const server = createServer((near) => {
      const far = connect(Number(to.port), to.hostname);
      for (const [a, b] of [[near, far], [far, near]] as const) {
        this.#sockets.add(a);
        a.pipe(b);
        a.on("error", () => b.destroy());
        a.on("close", () => {
          this.#sockets.delete(a);
          b.destroy();
        });
      }
    });
    this.#server = server;
    await new Promise<void>((ok) => server.listen(this.#port, "127.0.0.1", ok));
    const address = server.address();
    if (typeof address === "object" && address !== null) this.#port = address.port;
  }

  async down(): Promise<void> {
    const server = this.#server;
    this.#server = undefined;
    if (server === undefined) return;
    const closed = new Promise<void>((ok) => server.close(() => { ok(); }));
    for (const s of this.#sockets) s.destroy();
    await closed;
  }
}

async function newAccount(d: ExtDriver, line: Line): Promise<void> {
  const token = randomBytes(32);
  const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, { method: "POST", headers: { "PassReach-Mock-Control": "1" } });
  expect(r.ok, await r.text()).toBe(true);
  const link = `passreach:invite?u=${encodeURIComponent(line.url)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;
  await d.open("setup.html");
  expect(await send(d, "setup.invite", { link })).toMatchObject({ ok: true });
  const kit = await send(d, "setup.create", { link, password: PASSWORD });
  expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
  await send(d, "setup.kitStored", {});
}

interface Saves {
  saved?: string[];
  running?: Promise<unknown>;
}

/** Starts three rows of saves in the page; each row ends at its first failure. */
function startSaves(d: ExtDriver, prefix: string): Promise<void> {
  return d.evaluate((prefix) => {
    const g = globalThis as unknown as { browser?: unknown; chrome?: unknown };
    const api = (g.browser ?? g.chrome) as { runtime: { sendMessage(m: unknown): Promise<{ ok?: boolean } | undefined> } };
    const w = window as unknown as Saves;
    const saved: string[] = [];
    w.saved = saved;
    const row = async (r: number) => {
      for (let i = 0; i < 200; i++) {
        const name = `${prefix}-${String(r)}-${String(i)}`;
        const draft = { template: "login", name, fields: [], uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined };
        const reply = await api.runtime.sendMessage({ v: 1, kind: "vault.create", params: { draft } }).catch(() => undefined);
        if (reply?.ok !== true) return;
        saved.push(name);
      }
    };
    w.running = Promise.all([row(0), row(1), row(2)]);
  }, prefix);
}

const savedSoFar = (d: ExtDriver) => d.evaluate(() => (window as unknown as Saves).saved ?? [], null);

/** Unlocks the vault the restarted background holds and compares it with what was confirmed. */
async function expectAll(d: ExtDriver, confirmed: readonly string[], at: string): Promise<void> {
  await d.open("vault.html");
  expect(await send(d, "app.state", {}), at).toMatchObject({ ok: true, value: { status: { lock: "locked" } } });
  const unlocked = await send(d, "lock.password", { password: PASSWORD });
  expect(unlocked, `${at}: ${JSON.stringify(unlocked.failure)}`).toMatchObject({ ok: true, value: { lock: "unlocked" } });
  await expectNames(d, confirmed, at);
}

async function expectNames(d: ExtDriver, confirmed: readonly string[], at: string): Promise<void> {
  const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { name: string }[] };
  const names = list.value.map((x) => x.name);
  expect(confirmed.filter((n) => !names.includes(n)), `${at}: confirmed but gone`).toEqual([]);
  expect(names.filter((n, i) => names.indexOf(n) !== i), `${at}: there twice`).toEqual([]);
}

/** Back online, in a new background: everything goes to the server, and nothing is lost or doubled by it. */
async function expectSynced(d: ExtDriver, confirmed: readonly string[]): Promise<void> {
  await d.stopBackground();
  await expectAll(d, confirmed, "online again");
  await expect.poll(async () => (await send(d, "sync.now", {})).failure ?? null, { timeout: 30000 }).toBeNull();
  expect(await send(d, "app.state", {})).toMatchObject({ value: { status: { pendingWrites: 0, conflicts: 0 } } });
  await expectNames(d, confirmed, "after the sync");
}

/** Uneven steps over the first 600 ms of the saves. */
const moment = (round: number) => (round * 173) % 601;
const wait = (ms: number) => new Promise((ok) => setTimeout(ok, ms));

test("the background is stopped while saves are under way: every confirmed save stays", async ({ driver: d }) => {
  test.setTimeout(240_000);
  const line = new Line();
  await line.up();
  try {
    await newAccount(d, line);
    await d.open("vault.html");
    const confirmed: string[] = [];
    for (let round = 0; round < 10; round++) {
      // Every second round with the server there: saves and syncs mix.
      if (round % 2 === 0) await line.down();
      else await line.up();
      await startSaves(d, `r${String(round)}`);
      await wait(moment(round));
      await d.stopBackground();
      // The page lives on: what it had seen confirmed by now counts.
      await d.evaluate(async () => {
        await (window as unknown as Saves).running;
      }, null);
      confirmed.push(...(await savedSoFar(d)));
      await line.down();
      await expectAll(d, confirmed, `round ${String(round)}`);
    }
    expect(confirmed.length).toBeGreaterThan(10);
    await line.up();
    await expectSynced(d, confirmed);
  } finally {
    await line.down();
  }
});

test("the browser is killed while saves are under way: every confirmed save stays", async ({ extBrowser }, info) => {
  test.setTimeout(240_000);
  const profile = mkdtempSync(join(tmpdir(), `pr-crash-${extBrowser}-`));
  const start = () => launch(extBrowser, { locale: "en-US", scheme: "dark", port: extPort(info.parallelIndex), profile });
  const line = new Line();
  await line.up();
  let d = await start();
  try {
    await newAccount(d, line);
    await d.open("vault.html");
    const confirmed: string[] = [];
    for (let round = 0; round < 5; round++) {
      if (round % 2 === 0) await line.down();
      else await line.up();
      await startSaves(d, `k${String(round)}`);
      await wait(moment(round + 1));
      // A lower bound: saves confirmed after this only add to it.
      confirmed.push(...(await savedSoFar(d)));
      await d.kill();
      await line.down();
      d = await start();
      await expectAll(d, confirmed, `round ${String(round)}`);
    }
    expect(confirmed.length).toBeGreaterThan(5);
    await line.up();
    await expectSynced(d, confirmed);
  } finally {
    await d.close().catch(() => undefined);
    await line.down();
    rmSync(profile, { recursive: true, force: true });
  }
});
