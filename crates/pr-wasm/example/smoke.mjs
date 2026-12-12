// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Node smoke test of the WASM bindings against the fake (F-04, ADR 0575).
// Run after `just wasm`:  node crates/pr-wasm/example/smoke.mjs [pkg-dir]
// It checks that the bindings load, that values cross the boundary in the
// shape of the generated TypeScript declarations, and that errors reject
// with `code` and the I-01 `message`.

import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const pkg = resolve(process.argv[2] ?? "target/wasm-pkg");
const mod = await import(pathToFileURL(resolve(pkg, "pr_wasm.js")).href);
mod.initSync({ module: await readFile(resolve(pkg, "pr_wasm_bg.wasm")) });
const { WasmClient, parseOrigin } = mod;

const c = WasmClient.fake("locked");
assert.equal(c.status().lock, "locked");

// Errors reject with the serialized ClientError plus code and message.
await assert.rejects(c.vaultList({ view: "all", tag: undefined, template: undefined, sort: "name" }), (e) => {
  assert.equal(e.kind, "locked");
  assert.equal(e.code, "Locked");
  assert.equal(e.message.id, "lock-title");
  return true;
});
await assert.rejects(c.unlockWithPassword("wrong"), (e) => e.kind === "wrongPassword" && e.attempts === 1);

const events = c.events();
const status = await c.unlockWithPassword(WasmClient.fakePassword());
assert.equal(status.lock, "unlocked");
assert.ok(status.pendingWrites > 0);
assert.equal((await events.next()).kind, "statusChanged");

const items = await c.vaultList({ view: "all", sort: "name" });
assert.ok(items.length > 150, `listed ${items.length} items`);
const mail = items.find((i) => i.name === "Mail");
assert.ok(mail && mail.sigil.kind === "web");
assert.equal(typeof mail.id, "string");

const view = await c.vaultGet(mail.id);
const pw = view.fields.find((f) => f.kind === "password");
assert.equal(pw.value.kind, "hidden");
const secret = await c.vaultReveal(pw.value.handle);
assert.equal(typeof secret, "string");
assert.ok(secret.length > 0);

const cands = await c.autofillCandidates(parseOrigin("https://www.mail.test"));
assert.ok(cands.hits.some((x) => x.item.name === "Mail"));
await assert.rejects(
  c.autofillFillPayload({ itemId: mail.id, frame: parseOrigin("http://www.mail.test"), confirmed: [] }),
  (e) => e.kind === "confirmationRequired" && e.confirmation === "insecureScheme",
);

const created = await c.vaultCreate({
  template: "login",
  name: "From JS",
  fields: [{ kind: "password", label: "Password", sensitive: true, value: { kind: "set", value: "s3cret-from-js" } }],
  uris: [{ uri: "https://js.test", matchMode: "host" }],
  tags: [],
  notes: "",
  favorite: false,
  reprompt: false,
});
assert.equal(created.summary.name, "From JS");

const att = await c.vaultAddAttachment(created.summary.id, "a.bin", new Uint8Array([1, 2, 3]));
assert.equal(att.size, 3);
assert.deepEqual(Array.from(await c.vaultAttachment(created.summary.id, att.id)), [1, 2, 3]);

assert.ok(c.sigil("web", "mail.test", 32).startsWith("<svg"));
assert.ok(c.homeSeal(64, true).startsWith("<svg"));
assert.equal((await c.templatesList()).length, 11);

c.fakeSetTrust({ kind: "serverUntrusted", reason: "rollback" });
await assert.rejects(c.syncNow(), (e) => e.kind === "serverUntrusted" && e.message.id === "conn-rollback-body");
c.fakeFailNext({ kind: "offline" });
await assert.rejects(c.healthReport(), (e) => e.code === "Offline");

console.log(`pr-wasm smoke: ok (${items.length} items listed)`);
