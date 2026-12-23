// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Node smoke test of the WASM bindings against the fake (F-04, ADR 0575).
// Run with `just wasm-smoke` (or after `just wasm-fake`:
// node crates/pr-wasm/example/smoke.mjs target/wasm-pkg-fake).
// It checks that the bindings load, that values cross the boundary in the
// shape of the generated TypeScript declarations, that errors reject with a
// PassReachError, that hostile input from JavaScript is refused, and that
// large attachments cross as Uint8Array in reasonable time.

import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const pkg = resolve(process.argv[2] ?? "target/wasm-pkg-fake");
const mod = await import(pathToFileURL(resolve(pkg, "pr_wasm.js")).href);
mod.initSync({ module: await readFile(resolve(pkg, "pr_wasm_bg.wasm")) });
const { WasmClient, parseOrigin, isPassReachError } = mod;

const c = WasmClient.fake("locked");
assert.equal(c.status().lock, "locked");

// Errors reject with a PassReachError: errorCode, the error data and the
// I-01 user message.
await assert.rejects(c.vaultList({ view: "all", tag: undefined, template: undefined, sort: "name" }), (e) => {
  assert.ok(e instanceof Error && isPassReachError(e));
  assert.equal(e.name, "PassReachError");
  assert.equal(e.errorCode, "Locked");
  assert.equal(e.error.kind, "locked");
  assert.equal(e.userMessage.id, "lock-title");
  assert.equal(typeof e.message, "string");
  return true;
});
await assert.rejects(c.unlockWithPassword("wrong"), (e) => e.error.kind === "wrongPassword" && e.error.attempts === 1);

const events = c.events();
const status = await c.unlockWithPassword(WasmClient.fakePassword());
assert.equal(status.lock, "unlocked");
assert.ok(status.pendingWrites > 0);
assert.equal((await events.next()).kind, "statusChanged");

// A server error code is not overwritten by the binding.
c.fakeFailNext({ kind: "server", code: "Teapot" });
await assert.rejects(c.healthReport(), (e) => e.errorCode === "Server" && e.error.code === "Teapot");
c.fakeFailNext({ kind: "quotaExceeded" });
await assert.rejects(c.healthReport(), (e) => e.errorCode === "QuotaExceeded");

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

const web = (o) => ({ kind: "web", origin: parseOrigin(o), url: undefined });
const cands = await c.autofillCandidates(web("https://www.mail.test"));
assert.ok(cands.hits.some((x) => x.item.name === "Mail"));

// Filling: tokens, not kinds; only the requested field kinds.
const target = (frame) => ({ kind: "web", frame: parseOrigin(frame), top: undefined, formAction: undefined, url: undefined });
const request = { itemId: mail.id, target: target("http://www.mail.test"), mode: "login", fields: ["username", "password"], confirmations: [] };
let tokens;
await assert.rejects(c.autofillFillPayload(request), (e) => {
  assert.equal(e.error.kind, "confirmationRequired");
  assert.deepEqual(e.error.confirmations.map((x) => x.kind), ["insecureScheme"]);
  tokens = e.error.confirmations.map((x) => x.token);
  return true;
});
const payload = await c.autofillFillPayload({ ...request, confirmations: tokens });
assert.equal(typeof payload.password, "string");
await assert.rejects(c.autofillFillPayload({ ...request, confirmations: tokens }), (e) => e.errorCode === "ConfirmationRequired");

// The fill mode comes from trusted UI; payment data asks its own warning.
const card = (await c.vaultList({ view: "cards", sort: "name" })).find((i) => !i.reprompt);
const cardRequest = { itemId: card.id, target: target("https://pay.test"), mode: "card", fields: ["card_number"], confirmations: [] };
await assert.rejects(c.autofillFillPayload(cardRequest), (e) => {
  assert.deepEqual(e.error.confirmations.map((x) => x.kind), ["unrelated", "paymentData"]);
  return true;
});
await assert.rejects(c.autofillFillPayload({ ...cardRequest, mode: "login" }), (e) => e.errorCode === "InvalidInput");

// Hostile origins from JavaScript are refused before any check.
for (const frame of [{ scheme: "data", host: "x" }, { scheme: "", host: "" }, { scheme: "https", host: "a b" }]) {
  await assert.rejects(
    c.autofillFillPayload({ ...request, target: { kind: "web", frame, top: undefined, formAction: undefined, url: undefined } }),
    (e) => e.errorCode === "InvalidInput",
  );
}
assert.throws(() => parseOrigin("null"), (e) => isPassReachError(e));
const normalised = await c.autofillClassify({ kind: "web", origin: { scheme: "https", host: "www.mail.test", port: 443 } }, mail.id);
assert.equal(normalised.level, "hit", "port 443 is the default port");

const created = await c.vaultCreate({
  template: "login",
  name: "From JS",
  fields: [{ kind: "password", label: "Password", sensitive: true, value: { kind: "set", value: "s3cret-from-js" } }],
  uris: [{ uri: "https://js.test", matchMode: "host" }],
  tags: [],
  notes: "",
  favorite: false,
  reprompt: false,
  sigilOverride: { text: "JS", color: 4 },
});
assert.equal(created.summary.name, "From JS");
assert.equal(created.summary.sigil.custom.text, "JS");

// Attachments cross as Uint8Array, also large ones.
const att = await c.vaultAddAttachment(created.summary.id, "a.bin", new Uint8Array([1, 2, 3]));
assert.equal(att.size, 3);
const back = await c.vaultAttachment(created.summary.id, att.id);
assert.ok(back instanceof Uint8Array);
assert.deepEqual(Array.from(back), [1, 2, 3]);
const big = new Uint8Array(64 * 1024 * 1024);
big[big.length - 1] = 7;
const t0 = performance.now();
const bigAtt = await c.vaultAddAttachment(created.summary.id, "big.bin", big);
const bigBack = await c.vaultAttachment(created.summary.id, bigAtt.id);
const ms = performance.now() - t0;
assert.equal(bigBack.length, big.length);
assert.equal(bigBack[big.length - 1], 7);
assert.ok(ms < 5000, `64 MiB attachment round trip took ${ms.toFixed(0)} ms`);

assert.ok(c.sigil("web", "mail.test", 32).startsWith("<svg"));
assert.ok(c.homeSeal(64, true).startsWith("<svg"));
assert.equal((await c.templatesList()).length, 11);

// Pairing as the existing device: approving the hand-over needs the
// master password (ADR 0572); a PIN is refused and the pairing stays open.
const pairingProof = { kind: "password", value: WasmClient.fakePassword() };
const offer = await c.devicesStartPairing();
c.fakeSimulateNewDevice(offer.id);
const pairing = await c.devicesPairingStatus(offer.id);
assert.equal(pairing.peer.safetyNumber.split(" ").length, 6);
await assert.rejects(c.devicesConfirmPairing(offer.id, true, { kind: "pin", value: "123456" }), (e) => e.errorCode === "InvalidInput");
assert.equal((await c.devicesConfirmPairing(offer.id, true, pairingProof)).name, pairing.peer.name);

// Pairing with a second fake: the new device names itself. The approval
// waits for the new device's decision (ADR 0124), so a "no" there after
// the approval hands nothing over and adds no device.
const fresh = WasmClient.fake("noAccount", 11);
const devicesBefore = (await c.devicesList()).length;
const offer2 = await c.devicesStartPairing();
await assert.rejects(fresh.pairAsNewDevice(offer2.link, { name: "", platform: "android" }), (e) => e.errorCode === "InvalidInput");
const session = await fresh.pairAsNewDevice(offer2.link, { name: "Kitchen tablet", platform: "android" });
const peer = (await c.devicesPairingStatus(offer2.id)).peer;
assert.equal(peer.name, "Kitchen tablet");
assert.equal(peer.platform, "android");
const approval = c.devicesConfirmPairing(offer2.id, true, pairingProof);
await assert.rejects(fresh.confirmPairing(session.id, false), (e) => e.errorCode === "PairingMismatch");
await assert.rejects(approval, (e) => e.errorCode === "PairingMismatch" && e.userMessage.id === "pair-rejected");
assert.equal((await c.devicesList()).length, devicesBefore);
// Both say yes: the hand-over follows the new device's decision.
const fresh2 = WasmClient.fake("noAccount", 14);
const offer3 = await c.devicesStartPairing();
const session3 = await fresh2.pairAsNewDevice(offer3.link, { name: "Kitchen tablet", platform: "android" });
const [joined, joinedStatus] = await Promise.all([c.devicesConfirmPairing(offer3.id, true, pairingProof), fresh2.confirmPairing(session3.id, true)]);
assert.equal(joinedStatus.account.deviceId, joined.id);

// The extension does not offer PIN unlock until the owner decides (SCR-08).
await assert.rejects(c.setPin("13579024", pairingProof), (e) => e.errorCode === "Unsupported");

// Showing the emergency kit is logged (ADR 0126).
await c.emergencyKit(pairingProof);
assert.equal((await c.securityLog())[0].kind, "emergencyKitShown");

// Account setup and recovery take this device's name and platform.
const setup = WasmClient.fake("noAccount", 12);
const invite = await setup.inspectInvite("passreach:invite?u=https%3A%2F%2Fvault.home.test&f=" + "A".repeat(52) + "&t=" + "B".repeat(52));
assert.deepEqual(invite.serverUrls, ["https://vault.home.test"]);
await assert.rejects(setup.inspectInvite("https://vault.home.test/invite"), (e) => e.errorCode === "InviteInvalid");
const rescue = WasmClient.fake("noAccount", 13);
await rescue.loginWithRecoveryCode({ kit: "FAKE-KIT2-ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567-ABCD-EFGH-IJKQ", device: { name: "Borrowed", platform: "chromium" } }, "FAKE1-RECOV-ERYCO-DEAAA-BBBBB-CCCCC", "a brand new master password");
assert.ok((await rescue.devicesList()).some((d) => d.thisDevice && d.name === "Borrowed" && d.platform === "chromium"));

// A key rotation makes a new emergency kit, confirmed after it was shown.
const proof = { kind: "password", value: WasmClient.fakePassword() };
assert.equal(await c.rotationState(), undefined);
const oldKit = await c.emergencyKit(proof);
// The user confirms which devices stay (SCR-15).
const preview = await c.devicesStayPreview(undefined);
const stay = { headSeq: preview.headSeq, remaining: preview.devices.map((d) => d.device.id) };
assert.ok(stay.remaining.length > 1);
await c.rotateKeys(stay, proof);
assert.equal((await c.rotationState()).kitConfirmed, false);
await assert.rejects(c.confirmRotationKit(), (e) => e.errorCode === "InvalidState");
const newKit = await c.emergencyKit(proof);
assert.notEqual(newKit.secretKey, oldKit.secretKey);
assert.equal(newKit.accountId, oldKit.accountId);
assert.equal((await c.confirmRotationKit()).kitConfirmed, true);
assert.equal(await c.rotationState(), undefined);

c.fakeSetTrust({ kind: "serverUntrusted", reason: "rollback" });
await assert.rejects(c.syncNow(), (e) => e.error.kind === "serverUntrusted" && e.userMessage.id === "conn-rollback-body");
c.fakeFailNext({ kind: "offline" });
await assert.rejects(c.healthReport(), (e) => e.errorCode === "Offline");

console.log(`pr-wasm smoke: ok (${items.length} items listed, 64 MiB attachment in ${ms.toFixed(0)} ms)`);
