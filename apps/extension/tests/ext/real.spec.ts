// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// End-to-end smoke of the extension on the REAL client against the mock
// server (E-01 sprint). Runs only when PR_MOCK_URL and PR_MOCK_SERVER_ID
// are set and the extension was built with
//   PR_CLIENT=real PR_WASM_PKG=<real pr-wasm package> PR_DEV_HOSTS=1 node build/build.mjs
// (PR_DEV_HOSTS grants http://127.0.0.1/* without a prompt).

import { randomBytes } from "node:crypto";
import process from "node:process";
import { send } from "./driver";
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
});
