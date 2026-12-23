// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// End-to-end smoke of the extension on the REAL client (E-01 sprint), in
// Chromium and Firefox. Runs only when PR_MOCK_URL and PR_MOCK_SERVER_ID
// are set. Since the client verifies PassReach-Server-Sig (H-4), the server
// must sign for real: `passreachd --data DIR --test-control`, built with `--features test-control` (its /mock/*
// control endpoints mint the invitations), not pr-mock-server, whose fake
// signer the client rightly refuses. The extension must be built with
//   PR_CLIENT=real PR_WASM_PKG=<real pr-wasm package> PR_DEV_HOSTS=1 node build/build.mjs
// (PR_DEV_HOSTS grants http://127.0.0.1/* without a prompt).

import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import process from "node:process";
import { launch, send, waitFor, waitReady } from "./driver";
import { extPort } from "./fixture";
import { expect, test } from "./fixture";

const MOCK = process.env["PR_MOCK_URL"] ?? "";
const SERVER_ID = process.env["PR_MOCK_SERVER_ID"] ?? "";
const PASSWORD = "sprint alpha master password";
const SITES = resolve(dirname(fileURLToPath(import.meta.url)), "../../../../tests/sites/hosts");

function b32(bytes: Uint8Array): string {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += A[(acc >> bits) & 31] ?? "";
    }
  }
  if (bits > 0) out += A[(acc << (5 - bits)) & 31] ?? "";
  return out;
}

test.describe.configure({ mode: "serial" });
test.skip(MOCK === "" || SERVER_ID === "", "needs PR_MOCK_URL and PR_MOCK_SERVER_ID (mock server running)");

let kitLink = "";

test("real client: create an account from an invitation, lock, unlock, store an item", async ({ driver: d }) => {
  const token = randomBytes(32);
  const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, { method: "POST", headers: { "PassReach-Mock-Control": "1" } });
  expect(r.ok, await r.text()).toBe(true);
  const link = `passreach:invite?u=${encodeURIComponent(MOCK)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;

  await d.open("setup.html");
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { demo: false, status: { lock: "noAccount" } } });
  expect(await send(d, "setup.invite", { link })).toMatchObject({ ok: true });
  const kit = (await send(d, "setup.create", { link, password: PASSWORD })) as { ok: boolean; value: { link: string }; failure?: unknown };
  expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
  kitLink = kit.value.link;
  expect(kitLink).toMatch(/^passreach:kit\?/);
  await send(d, "setup.kitStored", {});

  await d.open("vault.html");
  expect(await send(d, "lock.lock", {})).toMatchObject({ ok: true, value: { lock: "locked" } });
  // The lock screen's state works although the sprint client has no PIN/passkey methods.
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "locked" }, unlock: { pin: false, platformKey: false } } });
  expect((await send(d, "lock.password", { password: "wrong wrong wrong" })).ok).toBe(false);
  expect(await send(d, "lock.password", { password: PASSWORD })).toMatchObject({ ok: true, value: { lock: "unlocked" } });
  const created = await send(d, "vault.create", {
    draft: { template: "login", name: "Example", fields: [
      { fieldId: undefined, kind: "username", label: "Username", section: undefined, sensitive: false, value: { kind: "set", value: "alice" } },
      { fieldId: undefined, kind: "password", label: "Password", section: undefined, sensitive: true, value: { kind: "set", value: "s3cret-Example-pw" } },
    ], uris: [{ uri: "https://login.example.com/", matchMode: "host" }], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined },
  });
  expect(created.ok, JSON.stringify(created.failure)).toBe(true);
  const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { name: string }[] };
  expect(list.value.map((x) => x.name)).toContain("Example");
  // ADR 0700: the change goes to the server without a sync command.
  await expect.poll(async () => ((await send(d, "app.state", {})) as { value: { status: { pendingWrites: number } } }).value.status.pendingWrites, { timeout: 10_000 }).toBe(0);
  const again = (await send(d, "sync.now", {})) as { ok: boolean; value: { pushed: number } };
  expect(again).toMatchObject({ ok: true, value: { pushed: 0 } });
});

test("real client: sign in on a second device with the kit link and the master password", async ({ driver: d }) => {
  test.skip(kitLink === "", "first test made no account");
  await d.open("setup.html");
  const s = await send(d, "account.login", { serverUrl: MOCK, secret: kitLink, password: PASSWORD });
  expect(s, JSON.stringify(s.failure)).toMatchObject({ ok: true, value: { lock: "unlocked" } });
  await d.open("vault.html");
  await send(d, "sync.now", {});
  const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { name: string }[] };
  expect(list.value.map((x) => x.name)).toContain("Example");

  // The popup on the item's site: the item is a hit; its password can be revealed (copy).
  expect((await send(d, "demo.page", { url: "https://login.example.com/signin" })).ok).toBe(true);
  await d.open("popup.html");
  const popup = (await send(d, "popup.open", {})) as { ok: boolean; value: { hits: { id: string; name: string }[]; recent: unknown[] }; failure?: unknown };
  expect(popup.ok, JSON.stringify(popup.failure)).toBe(true);
  expect(popup.value.hits.map((x) => x.name)).toContain("Example");
  const id = popup.value.hits[0]?.id ?? "";
  const item = (await send(d, "vault.get", { id })) as { ok: boolean; value: { item: { fields: { kind: string; value: { kind: string; handle?: unknown } }[] } } };
  const pw = item.value.item.fields.find((f) => f.kind === "password");
  expect(pw?.value.kind).toBe("hidden");
  expect(await send(d, "vault.reveal", { handle: pw?.value.handle })).toEqual({ ok: true, value: "s3cret-Example-pw" });
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "unlocked" }, demo: false } });
  await d.open("vault.html");
  expect(await send(d, "settings.get", {})).toMatchObject({ ok: true, value: { lockTimeoutSecs: 900 } });
  const found = (await send(d, "vault.search", { query: "exam", filter: null })) as { ok: boolean; value: { name: string }[] };
  expect(found.value.map((x) => x.name)).toContain("Example");

  // The pages render on the real client: popup list, vault items, lock screen.
  await d.open("popup.html");
  expect(await waitReady(d)).toBe("list");
  await d.open("vault.html");
  await waitFor(d, () => document.body.dataset["ready"] === "items", null);
  expect(await send(d, "lock.lock", {})).toMatchObject({ ok: true, value: { lock: "locked" } });
  await d.open("popup.html");
  expect(await waitReady(d)).toBe("lock");
});

test("real client: the account stays, locked, across a browser restart (H-1b)", async ({ extBrowser }, info) => {
  const profile = mkdtempSync(join(tmpdir(), `pr-h1b-${extBrowser}-`));
  const port = extPort(info.parallelIndex);
  try {
    const token = randomBytes(32);
    const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, { method: "POST", headers: { "PassReach-Mock-Control": "1" } });
    expect(r.ok, await r.text()).toBe(true);
    const link = `passreach:invite?u=${encodeURIComponent(MOCK)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;

    let d = await launch(extBrowser, { locale: "de-DE", scheme: "dark", port, profile });
    try {
      await d.open("setup.html");
      expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "noAccount" } } });
      expect(await send(d, "setup.invite", { link })).toMatchObject({ ok: true });
      const kit = await send(d, "setup.create", { link, password: PASSWORD });
      expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
      await send(d, "setup.kitStored", {});
      await d.open("vault.html");
      const created = await send(d, "vault.create", {
        draft: { template: "login", name: "Kept", fields: [], uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined },
      });
      expect(created.ok, JSON.stringify(created.failure)).toBe(true);
      expect((await send(d, "sync.now", {})).ok).toBe(true);
    } finally {
      await d.close();
    }

    // Restart: same profile, new browser. The URK is gone; the account is not.
    d = await launch(extBrowser, { locale: "de-DE", scheme: "dark", port, profile });
    try {
      await d.open("vault.html");
      expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "locked" } } });
      // Nothing at rest unlocks without the master password.
      expect((await send(d, "lock.password", { password: "wrong wrong wrong" })).ok).toBe(false);
      expect(await send(d, "lock.password", { password: PASSWORD })).toMatchObject({ ok: true, value: { lock: "unlocked" } });
      await send(d, "sync.now", {});
      const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { name: string }[] };
      expect(list.value.map((x) => x.name)).toContain("Kept");
    } finally {
      await d.close();
    }
  } finally {
    rmSync(profile, { recursive: true, force: true });
  }
});

// ADR 0680 step 4: with the server unreachable (the mock drops every
// connection), a restarted browser shows the account locked and offline,
// unlocks from the stored chain, commit pages and outbox, lists the items
// and takes a new item into the outbox.
test("real client: the extension starts locked and unlocks offline (F offline)", async ({ extBrowser }, info) => {
  test.skip(extBrowser !== "chromium", "profile reuse is wired for Chromium only");
  const profile = mkdtempSync(join(tmpdir(), "pr-off-chromium-"));
  const port = extPort(info.parallelIndex);
  const control = { method: "POST", headers: { "PassReach-Mock-Control": "1" } };
  try {
    const token = randomBytes(32);
    const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, control);
    expect(r.ok, await r.text()).toBe(true);
    const link = `passreach:invite?u=${encodeURIComponent(MOCK)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;

    let d = await launch("chromium", { locale: "de-DE", scheme: "dark", port, profile });
    try {
      await d.open("setup.html");
      expect(await send(d, "setup.invite", { link })).toMatchObject({ ok: true });
      const kit = await send(d, "setup.create", { link, password: PASSWORD });
      expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
      await send(d, "setup.kitStored", {});
      await d.open("vault.html");
      const created = await send(d, "vault.create", {
        draft: { template: "login", name: "Online", fields: [], uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined },
      });
      expect(created.ok, JSON.stringify(created.failure)).toBe(true);
      expect((await send(d, "sync.now", {})).ok).toBe(true);
    } finally {
      await d.close();
    }

    // Server unreachable from here on.
    expect((await fetch(`${MOCK}/mock/faults/drop?count=100000`, control)).ok).toBe(true);
    try {
      d = await launch("chromium", { locale: "de-DE", scheme: "dark", port, profile });
      try {
        await d.open("vault.html");
        expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "locked", connection: "offline" } } });
        expect((await send(d, "lock.password", { password: "wrong wrong wrong" })).ok).toBe(false);
        expect(await send(d, "lock.password", { password: PASSWORD })).toMatchObject({ ok: true, value: { lock: "unlocked" } });
        const added = await send(d, "vault.create", {
          draft: { template: "login", name: "Offline", fields: [], uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined },
        });
        expect(added.ok, JSON.stringify(added.failure)).toBe(true);
        const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { name: string }[] };
        expect(list.value.map((x) => x.name).sort()).toEqual(["Offline", "Online"]);
      } finally {
        await d.close();
      }
    } finally {
      await fetch(`${MOCK}/mock/faults/clear`, control);
    }
  } finally {
    rmSync(profile, { recursive: true, force: true });
  }
});

// The handbook (chapter 6) asks for no sync after signing in: the kit login
// alone leaves a copy that opens without the server.
test("real client: a browser that just signed in with the kit unlocks offline", async ({ extBrowser }, info) => {
  test.skip(extBrowser !== "chromium", "profile reuse is wired for Chromium only");
  test.skip(kitLink === "", "first test made no account");
  const profile = mkdtempSync(join(tmpdir(), "pr-kit-chromium-"));
  const port = extPort(info.parallelIndex);
  const control = { method: "POST", headers: { "PassReach-Mock-Control": "1" } };
  try {
    let d = await launch("chromium", { locale: "de-DE", scheme: "dark", port, profile });
    try {
      await d.open("setup.html");
      const s = await send(d, "account.login", { serverUrl: MOCK, secret: kitLink, password: PASSWORD });
      expect(s.ok, JSON.stringify(s.failure)).toBe(true);
    } finally {
      await d.close();
    }

    expect((await fetch(`${MOCK}/mock/faults/drop?count=100000`, control)).ok).toBe(true);
    try {
      d = await launch("chromium", { locale: "de-DE", scheme: "dark", port, profile });
      try {
        await d.open("vault.html");
        expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "locked", connection: "offline" } } });
        expect(await send(d, "lock.password", { password: PASSWORD })).toMatchObject({ ok: true, value: { lock: "unlocked" } });
        const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { name: string }[] };
        expect(list.value.map((x) => x.name)).toContain("Example");
      } finally {
        await d.close();
      }
    } finally {
      await fetch(`${MOCK}/mock/faults/clear`, control);
    }
  } finally {
    rmSync(profile, { recursive: true, force: true });
  }
});

test("real client: fill a T-03 login page in a web tab (F-ext-core)", async ({ driver: d }) => {
  test.skip(kitLink === "", "first test made no account");
  // banking.bank.test/anmelden.html (relative form action) from the T-03
  // corpus, served on loopback: the dev build holds http://127.0.0.1/*.
  const html = readFileSync(join(SITES, "banking.bank.test", "anmelden.html"));
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const addr = server.address();
  const pageUrl = `http://127.0.0.1:${String(typeof addr === "object" && addr !== null ? addr.port : 0)}/anmelden.html`;
  try {
    await d.open("setup.html");
    const s = await send(d, "account.login", { serverUrl: MOCK, secret: kitLink, password: PASSWORD });
    expect(s, JSON.stringify(s.failure)).toMatchObject({ ok: true, value: { lock: "unlocked" } });
    await d.open("vault.html");
    await send(d, "sync.now", {});
    const list = (await send(d, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { id: string; name: string }[] };
    const id = list.value.find((x) => x.name === "Example")?.id ?? "";
    expect(id).not.toBe("");

    // Only the popup may ask for a fill. The web page opens in a new, active
    // tab; the popup page stays open behind it.
    await d.open("popup.html");
    const tabId = await d.evaluate(async (url) => {
      const g = globalThis as unknown as { browser?: unknown; chrome?: unknown };
      const api = (g.browser ?? g.chrome) as { tabs: { create(p: unknown): Promise<{ id: number }>; get(id: number): Promise<{ status?: string; url?: string }> } };
      const t = await api.tabs.create({ url, active: true });
      // Firefox reports the initial about:blank as "complete" first: wait for the page itself.
      for (let i = 0; i < 200; i++) {
        const now = await api.tabs.get(t.id);
        if (now.status === "complete" && now.url === url) break;
        await new Promise((ok) => setTimeout(ok, 50));
      }
      return t.id;
    }, pageUrl);
    const page = { origin: new URL(pageUrl).origin, tabId };

    // A plain http page on another host: the item is unrelated there, so
    // filling needs the explicit confirmation; without it nothing is filled.
    const plain = await send(d, "fill.item", { id, confirm: "none", page });
    expect(plain, JSON.stringify(plain)).toMatchObject({ ok: true, value: { outcome: "needsConfirm" } });
    expect(await send(d, "fill.item", { id, confirm: "unrelated", page })).toMatchObject({ ok: true, value: { outcome: "filled", username: true, password: true } });
    const values = await d.evaluate(async (tab) => {
      const g = globalThis as unknown as { browser?: unknown; chrome?: unknown };
      const api = (g.browser ?? g.chrome) as { scripting: { executeScript(p: unknown): Promise<{ result?: unknown }[]> } };
      const [r] = await api.scripting.executeScript({
        target: { tabId: tab },
        func: () => [
          (document.querySelector("input[name=ktonr]") as HTMLInputElement).value,
          (document.querySelector("input[name=pin]") as HTMLInputElement).value,
        ],
      });
      return r?.result as string[];
    }, tabId);
    expect(values).toEqual(["alice", "s3cret-Example-pw"]);
  } finally {
    server.close();
  }
});

// The save prompt on the real core is not covered here: the capture content
// script reports only trusted submissions (capture.ts checks isTrusted), so a
// scripted requestSubmit() from the test is rightly ignored. It needs real
// input through Marionette/CDP in the web tab.
test("real client: the generator answers once unlocked", async ({ driver: d }) => {
  test.skip(kitLink === "", "first test made no account");
  await d.open("setup.html");
  const s = await send(d, "account.login", { serverUrl: MOCK, secret: kitLink, password: PASSWORD });
  expect(s, JSON.stringify(s.failure)).toMatchObject({ ok: true, value: { lock: "unlocked" } });
  await d.open("popup.html");
  const g = await send(d, "gen.password", { options: { length: 24, uppercase: true, lowercase: true, digits: true, symbols: false, easyToType: true } });
  expect(g.ok, JSON.stringify(g)).toBe(true);
  expect(String(g.value)).toMatch(/^[A-Za-z0-9]{24}$/);
  const pp = await send(d, "gen.passphrase", { options: { words: 4, separator: ".", capitalize: false, includeNumber: false } });
  expect(pp.ok, JSON.stringify(pp)).toBe(true);
  expect(String(pp.value).split(".")).toHaveLength(4);
});
