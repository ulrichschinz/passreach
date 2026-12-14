// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Sprint smoke test of WasmClient.real() in Node (global fetch) against a
// running mock server: two instances of one account, create, sync, kit
// login, list. Build with `just wasm-real`, start `just mock`, then:
// node crates/pr-wasm/example/real-smoke.mjs target/wasm-pkg-real <base URL> <server_id hex>

import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const [pkgArg, base, serverId] = process.argv.slice(2);
const pkg = resolve(pkgArg ?? "target/wasm-pkg-real");
const mod = await import(pathToFileURL(resolve(pkg, "pr_wasm.js")).href);
mod.initSync({ module: await readFile(resolve(pkg, "pr_wasm_bg.wasm")) });
const { WasmClient } = mod;

const inv = await fetch(`${base}/mock/invites`, {
  method: "POST",
  headers: { "PassReach-Mock-Control": "1" },
});
assert.equal(inv.status, 200);
const body = new Uint8Array(await inv.arrayBuffer());
const token = Buffer.from(body.slice(body.length - 32)).toString("hex");
const link = WasmClient.inviteLink(base, serverId, token);

const PW = "correct horse battery staple";
const a = WasmClient.real();
assert.equal(a.status().lock, "noAccount");
const kit = await a.createAccount(link, PW, { name: "node-a", platform: "cli" });
assert.equal(a.status().lock, "unlocked");
const draft = {
  template: "login",
  name: "Mail",
  fields: [
    { fieldId: undefined, kind: "username", label: "Username", section: undefined, sensitive: false, value: { kind: "set", value: "alice" } },
    { fieldId: undefined, kind: "password", label: "Password", section: undefined, sensitive: true, value: { kind: "set", value: "s3cret" } },
  ],
  uris: [{ uri: "https://mail.example", matchMode: "host" }],
  tags: [],
  notes: "",
  favorite: false,
  reprompt: false,
  sigilOverride: undefined,
};
const item = await a.vaultCreate(draft);
assert.equal(item.summary.name, "Mail");
await a.syncNow();

const b = WasmClient.real();
await b.loginWithEmergencyKit(kit.link, PW, { name: "node-b", platform: "cli" });
const filter = { view: "all", tag: undefined, template: undefined, sort: "name" };
const list = await b.vaultList(filter);
assert.equal(list.length, 1);
assert.equal(list[0].subtitle, "alice");
console.log("real-smoke ok:", list.length, "item(s) synced to the second instance");
