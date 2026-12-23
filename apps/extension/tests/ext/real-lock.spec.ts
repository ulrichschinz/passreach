// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Locking, settings and "ask again" on the REAL client. Build and server as
// in real.spec.ts (PR_MOCK_URL and PR_MOCK_SERVER_ID of a
// `passreachd --test-control`).

import { randomBytes } from "node:crypto";
import { createServer, request as httpRequest, type Server } from "node:http";
import process from "node:process";
import { send, waitFor, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const MOCK = process.env["PR_MOCK_URL"] ?? "";
const SERVER_ID = process.env["PR_MOCK_SERVER_ID"] ?? "";
const PASSWORD = "lock spec master password";
test.skip(MOCK === "" || SERVER_ID === "", "needs PR_MOCK_URL and PR_MOCK_SERVER_ID");

function b32(bytes: Uint8Array): string {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const b of bytes) bits += b.toString(2).padStart(8, "0");
  return (bits.match(/.{1,5}/g) ?? []).map((x) => A[parseInt(x.padEnd(5, "0"), 2)] ?? "").join("");
}

/** A proxy in front of the server that can stop answering (accepts, never replies). */
async function proxy(): Promise<{ url: string; hang: (on: boolean) => void; swallow: (path: string | undefined) => void; hung: () => number; server: Server }> {
  let hanging = false;
  /** The server handles PUT requests to this path, but the answer never arrives. */
  let swallowed: string | undefined;
  let hung = 0;
  const target = new URL(MOCK);
  const server = createServer((req, res) => {
    if (hanging) {
      hung += 1;
      return;
    }
    const up = httpRequest({ host: target.hostname, port: target.port, path: req.url, method: req.method, headers: req.headers }, (r) => {
      if (req.method === "PUT" && req.url === swallowed) {
        r.resume();
        hung += 1;
        return;
      }
      res.writeHead(r.statusCode ?? 502, r.headers);
      r.pipe(res);
    });
    up.on("error", () => res.destroy());
    req.pipe(up);
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const a = server.address();
  const port = typeof a === "object" && a !== null ? a.port : 0;
  return { url: `http://127.0.0.1:${String(port)}`, hang: (on) => { hanging = on; }, swallow: (path) => { swallowed = path; }, hung: () => hung, server };
}

async function account(d: ExtDriver, url: string): Promise<void> {
  const token = randomBytes(32);
  const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, { method: "POST", headers: { "PassReach-Mock-Control": "1" } });
  expect(r.ok, await r.text()).toBe(true);
  const link = `passreach:invite?u=${encodeURIComponent(url)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;
  await d.open("setup.html");
  expect(await send(d, "setup.invite", { link })).toMatchObject({ ok: true });
  const kit = await send(d, "setup.create", { link, password: PASSWORD });
  expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
  await send(d, "setup.kitStored", {});
  await d.open("vault.html");
}

const draft = (name: string) => ({
  template: "login", name, fields: [{ fieldId: undefined, kind: "password", label: "Password", section: undefined, sensitive: true, value: { kind: "set", value: "SECRET-1" } }],
  uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined,
});
const statusOf = async (d: ExtDriver) => ((await send(d, "app.state", {})) as { value: { status: { lock: string; pendingWrites: number } } }).value.status;

for (const pending of [false, true]) {
  test(`"Lock" locks at once when the server accepts but never answers, ${pending ? "with" : "without"} an unsent change`, async ({ driver: d }) => {
    test.setTimeout(120_000);
    const p = await proxy();
    try {
      await account(d, p.url);
      const made = (await send(d, "vault.create", { draft: draft("First") })) as { ok: boolean; value: { item: { fields: { value: { handle: unknown } }[] } } };
      expect(made.ok).toBe(true);
      await expect.poll(async () => (await statusOf(d)).pendingWrites, { timeout: 15_000 }).toBe(0);
      p.hang(true);
      p.server.closeAllConnections();
      if (pending) {
        expect((await send(d, "vault.create", { draft: draft("Second") })).ok).toBe(true);
        // The background sends by itself and now waits for an answer.
        await expect.poll(() => p.hung(), { timeout: 15_000 }).toBeGreaterThan(0);
      }
      const before = Date.now();
      expect(await send(d, "lock.lock", {})).toMatchObject({ ok: true, value: { lock: "locked" } });
      expect(Date.now() - before).toBeLessThan(5_000);
      expect((await send(d, "vault.reveal", { handle: made.value.item.fields[0]?.value.handle })).ok).toBe(false);
      if (!pending) return;
      // The unsent change is on disk and goes out after the next unlock.
      p.hang(false);
      p.server.closeAllConnections();
      expect((await send(d, "lock.password", { password: PASSWORD })).ok).toBe(true);
      expect(((await send(d, "vault.search", { query: "Second", filter: null })) as { value: unknown[] }).value).toHaveLength(1);
      await expect.poll(async () => (await statusOf(d)).pendingWrites, { timeout: 40_000 }).toBe(0);
    } finally {
      p.hang(false);
      p.server.closeAllConnections();
      p.server.close();
    }
  });
}

test("a lock that cuts a password change says so, and the new password opens the vault", async ({ driver: d }) => {
  test.setTimeout(120_000);
  const next = "another master password";
  const p = await proxy();
  try {
    await account(d, p.url);
    expect((await send(d, "vault.create", { draft: draft("First") })).ok).toBe(true);
    await expect.poll(async () => (await statusOf(d)).pendingWrites, { timeout: 15_000 }).toBe(0);
    p.swallow("/v1/account/envelope");
    const change = send(d, "account.changePassword", { old: PASSWORD, new: next });
    await expect.poll(() => p.hung(), { timeout: 30_000 }).toBe(1);
    expect(await send(d, "lock.lock", {})).toMatchObject({ ok: true, value: { lock: "locked" } });
    expect(await change).toMatchObject({ ok: false, failure: { code: "InvalidState" } });
    await waitFor(d, () => document.body.innerText.includes("Versuche zuerst das neue Master-Passwort"), null);
    p.swallow(undefined);
    p.server.closeAllConnections();
    for (let i = 0; i < 2; i++) {
      expect(await send(d, "lock.password", { password: next })).toMatchObject({ ok: true });
      expect(((await send(d, "vault.search", { query: "First", filter: null })) as { value: unknown[] }).value).toHaveLength(1);
      expect((await send(d, "lock.lock", {})).ok).toBe(true);
    }
  } finally {
    p.server.closeAllConnections();
    p.server.close();
  }
});

test("the settings of this device survive a restart of the background", async ({ driver: d }) => {
  await account(d, MOCK);
  const s = (await send(d, "settings.get", {})) as { value: Record<string, unknown> };
  const mine = { lockTimeoutSecs: 120, clipboardClearSecs: 60, defaultMatchMode: "domain" };
  expect((await send(d, "settings.set", { settings: { ...s.value, ...mine } })).ok).toBe(true);
  await d.stopBackground();
  await d.open("vault.html");
  expect((await statusOf(d)).lock).toBe("locked");
  expect((await send(d, "lock.password", { password: PASSWORD })).ok).toBe(true);
  expect(await send(d, "settings.get", {})).toMatchObject({ value: mine });
});

test("an 'ask again' item needs the master password for its value and for switching that off", async ({ driver: d }) => {
  await account(d, MOCK);
  const made = (await send(d, "vault.create", { draft: { ...draft("Bank"), reprompt: true } })) as { value: { item: { revision: number; summary: { id: string }; fields: { fieldId: string; value: { handle: unknown } }[] } } };
  const it = made.value.item;
  const handle = it.fields[0]?.value.handle;
  const refused = { ok: false, failure: { code: "RepromptRequired" } };
  expect(await send(d, "vault.reveal", { handle })).toMatchObject(refused);
  const off = draft("Bank");
  const update = { id: it.summary.id, revision: it.revision, draft: { ...off, fields: [{ ...off.fields[0], fieldId: it.fields[0]?.fieldId, value: { kind: "keep" } }] } };
  expect(await send(d, "vault.update", update)).toMatchObject(refused);
  expect((await send(d, "access.confirm", { password: "wrong" })).ok).toBe(false);
  expect(await send(d, "vault.reveal", { handle })).toMatchObject(refused);
  expect(await send(d, "access.confirm", { password: PASSWORD })).toEqual({ ok: true, value: null });
  expect(await send(d, "vault.reveal", { handle })).toEqual({ ok: true, value: "SECRET-1" });
});
