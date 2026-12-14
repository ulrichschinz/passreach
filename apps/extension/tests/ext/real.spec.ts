// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// End-to-end smoke of the extension on the REAL client against the mock
// server (E-01 sprint). Runs only when PR_MOCK_URL and PR_MOCK_SERVER_ID
// are set and the extension was built with
//   PR_CLIENT=real PR_WASM_PKG=<real pr-wasm package> PR_DEV_HOSTS=1 node build/build.mjs
// (PR_DEV_HOSTS grants http://127.0.0.1/* without a prompt).

import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { launch, send, waitFor, waitReady } from "./driver";
import { extPort } from "./fixture";
import { expect, test } from "./fixture";

const MOCK = process.env["PR_MOCK_URL"] ?? "";
const SERVER_ID = process.env["PR_MOCK_SERVER_ID"] ?? "";
const PASSWORD = "sprint alpha master password";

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
  expect((await send(d, "sync.now", {})).ok).toBe(true);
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
  test.skip(extBrowser !== "chromium", "profile reuse is wired for Chromium only");
  const profile = mkdtempSync(join(tmpdir(), "pr-h1b-chromium-"));
  const port = extPort(info.parallelIndex);
  try {
    const token = randomBytes(32);
    const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, { method: "POST", headers: { "PassReach-Mock-Control": "1" } });
    expect(r.ok, await r.text()).toBe(true);
    const link = `passreach:invite?u=${encodeURIComponent(MOCK)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;

    let d = await launch("chromium", { locale: "de-DE", scheme: "dark", port, profile });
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
    d = await launch("chromium", { locale: "de-DE", scheme: "dark", port, profile });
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
