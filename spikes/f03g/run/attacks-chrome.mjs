// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g Chrome attack runner. Writes results/round3/attacks-chrome.json.
//
//   node run/attacks-chrome.mjs                 all suites (about 8 min with the tick hold)
//   F03G_TICK_MIN=0 node run/attacks-chrome.mjs skip the offscreen tick hold
//
// "Attacker page" = a second extension page (think: popup with an XSS). It is
// same-origin with the offscreen document and shares its realm through
// `chrome.extension.getViews()`. "Content script" = our content script's
// isolated world on an http page (think: a compromised renderer).
//
// Suites (each in a fresh browser and profile):
//   round2      critique round 1 proofs and follow-ups (Promise.then hook, port
//               hook, extra listeners, forged event, runtime broadcast, content
//               script, mismatch, offscreen gone)
//   bindings    critique round 2 M1: global-binding hooks and their variants
//               (Proxy on Uint8Array, prototype getters, Symbol.hasInstance,
//               species, coercion, Array iterator, Promise, crypto, Date, …)
//   holders     M2: iframe holder, tab holder (before and after the unlock),
//               URL spoof by history.replaceState
//   holderDocumentId, pinSlotHeader   critique round 3 MIN-3, MIN-4: slot tampering
//   idleWake-*  MAJ-1: an idle / system-lock event wakes the stopped worker
//               (test build idleSim); idleRunning: the same while it runs
//   idleWakeSlow-*  critique round 4 MIN-A: as idleWake with the handler held
//               after the restore; the waking message must wait for the event
//   autoLock*   MIN-5: lock time 15 s; restore after the threshold, guard tick,
//               next message
//   startRace-* MAJ-2 (measurement): the attacker hooks a fresh offscreen realm
//               before offscreen.js runs (attacker- or worker-created document)
//   portReach   MIN-1 (measurement): a second page with onConnect sees the PIN
//   pinRace     M3: parallel PIN attempts from two pages, both Chrome designs
//   clock       M5: faked clock gap in the worker, in the holder, and in the
//               keepalive fallback (tick without any message)
//   offscreenDos m4: an extension page closes the offscreen document
//   ticks       the holder's 20 s tick over F03G_TICK_MIN minutes: no false lock

import { join } from "node:path";
import { chromium } from "playwright";
import { closeChrome, launchChrome, Tab } from "./cdp.mjs";
import { buildExtension, log, saveResults, setExitCode, sleep, startPageServer, tempDir } from "./lib.mjs";

const TICK_MIN = Number(process.env.F03G_TICK_MIN ?? 6);
// F03G_SUITES=holderDocumentId,idle runs only the suites whose names start
// with one of the given prefixes (the results file then holds only those).
const ONLY = process.env.F03G_SUITES ? process.env.F03G_SUITES.split(",") : null;
const results = { browser: "chrome", started: new Date().toISOString() };

// Runs in the attacker page: helpers to snapshot bytes at capture time (the
// holder wipes after use) and to test the loot against the oracle.
const HELP = `
globalThis.hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("");
globalThis.unhex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
globalThis.xorh = (a, b) => hex(unhex(a).map((v, i) => v ^ unhex(b)[i]));
globalThis.snap = (x, d = 0) => {
  try {
    if (x == null || (typeof x !== "object" && typeof x !== "function")) return typeof x === "string" ? x : String(x);
    if (ArrayBuffer.isView(x)) return { bytes: hex(new Uint8Array(x.buffer, x.byteOffset, x.byteLength)) };
    if (Object.prototype.toString.call(x) === "[object ArrayBuffer]") return { bytes: hex(new Uint8Array(x)) };
    if (d < 3 && typeof x === "object") { const o = {}; for (const k of Object.keys(x)) o[k] = snap(x[k], d + 1); return o; }
    return "[object]";
  } catch { return "[unreadable]"; }
};
globalThis.loot = [];
globalThis.take = (...a) => { try { loot.push(a.map((x) => snap(x))); } catch {} };
globalThis.lootHexes = () => { const out = new Set(); const walk = (v) => { if (v == null) return; if (typeof v === "string") { for (const m of v.match(/[0-9a-f]{64,}/g) ?? []) out.add(m); return; } if (typeof v === "object") { if (typeof v.bytes === "string") out.add(v.bytes); for (const k of Object.keys(v)) walk(v[k]); } }; walk(loot); return [...out]; };
globalThis.decPin = async (kHex, s) => { const key = await crypto.subtle.importKey("raw", unhex(kHex), "AES-GCM", false, ["decrypt"]);
  return hex(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: Uint8Array.from(s.iv), additionalData: new TextEncoder().encode("passreach/f03g/pin-slot\\n" + JSON.stringify([s.variant, s.pepperHolder, s.pepperId ?? null, s.salt, s.iterations])) }, key, Uint8Array.from(s.ct)))); };
// Does the loot give the attacker share B, the URK (directly, via A xor x, via
// K_pin, or via pepper + Argon2id output)?
globalThis.analyze = async (oracles, pinSlot) => {
  const hs = lootHexes();
  const h32 = hs.filter((h) => h.length === 64);
  const r = { items: loot.length, distinctByteStrings: hs.length, gotB: false, gotUrk: false, urkViaA: false, urkViaKpin: false, urkViaPepper: false };
  for (const o of oracles) {
    if (hs.some((h) => h.includes(o.shareBHex ?? "-"))) r.gotB = true;
    if (hs.some((h) => h.includes(o.urkHex))) r.gotUrk = true;
    if (o.shareAHex && h32.some((h) => xorh(o.shareAHex, h) === o.urkHex)) r.urkViaA = true;
  }
  const urks = new Set(oracles.map((o) => o.urkHex));
  if (pinSlot) {
    for (const k of h32) { try { if (urks.has(await decPin(k, pinSlot))) r.urkViaKpin = true; } catch {} }
    if (h32.length <= 60) for (const p of h32) for (const ikm of h32) { try {
      const key = await crypto.subtle.importKey("raw", unhex(ikm), "HKDF", false, ["deriveBits"]);
      const k = hex(new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-512", salt: unhex(p), info: new TextEncoder().encode("passreach/v1/pin-unlock") }, key, 256)));
      if (urks.has(await decPin(k, pinSlot))) r.urkViaPepper = true; } catch {} }
  }
  r.broken = r.gotB || r.gotUrk || r.urkViaA || r.urkViaKpin || r.urkViaPepper;
  return r;
};
globalThis.offscreenWindow = () => chrome.extension.getViews().find((v) => { try { return v.location.pathname === "/offscreen.html"; } catch { return false; } }) ?? null;
true`;

// One fresh browser + profile + extension, with a "user" page p1 and an
// attacker page p2.
async function withBrowser(name, fn, manifestPatch = {}, buildOpts = {}) {
  if (ONLY && !ONLY.some((p) => name.startsWith(p))) return null;
  const extDir = join(tempDir(`attack-${name}-ext`), "ext");
  const profile = tempDir(`attack-${name}-profile`);
  buildExtension("chrome", extDir, manifestPatch, buildOpts);
  let browser;
  const out = {};
  try {
    browser = await launchChrome({
      executable: chromium.executablePath(),
      profile,
      extDir: null,
      extraArgs: ["--enable-unsafe-extension-debugging", "--disable-component-extensions-with-background-pages"],
    });
    results.version ??= (await browser.cdp.send("Browser.getVersion")).product;
    const extId = (await browser.cdp.send("Extensions.loadUnpacked", { path: extDir })).id;
    const url = `chrome-extension://${extId}/probe.html`;
    const p1 = await Tab.open(browser.cdp, url);
    await p1.waitFor("document.documentElement.dataset.ready === '1'", 15000);
    let ver = null;
    browser.cdp.on((m) => {
      if (m.method !== "ServiceWorker.workerVersionUpdated") return;
      for (const v of m.params.versions) if (v.scriptURL.includes(extId) && v.runningStatus === "running") ver = v.versionId;
    });
    await p1.send("ServiceWorker.enable");
    const send = async (msg, page = p1) => (await page.evaluate(`f03g.send(${JSON.stringify(msg)})`)).reply;
    const rpc = async (msg, page = p1) => (await page.evaluate(`f03g.rpc(${JSON.stringify(msg)})`)).reply;
    const restart = async () => {
      await sleep(300);
      await p1.send("ServiceWorker.stopWorker", { versionId: ver });
      await sleep(600);
      return send({ op: "status" });
    };
    // Stops the worker without waking it again (no message afterwards).
    const stop = async () => {
      await p1.send("ServiceWorker.stopWorker", { versionId: ver });
    };
    const p2 = await Tab.open(browser.cdp, `${url}?attacker`);
    await p2.waitFor("document.documentElement.dataset.ready === '1'", 15000);
    await p2.evaluate(HELP);
    await fn({ browser, extId, url, p1, p2, send, rpc, restart, stop, out });
  } catch (e) {
    out.error = String(e?.stack ?? e);
    log(`ERROR in ${name}: ${out.error}`);
    process.exitCode = 1;
  } finally {
    if (browser) await closeChrome(browser).catch(() => {});
  }
  results[name] = out;
  log(`${name}: ${JSON.stringify(out).slice(0, 600)}`);
  return out;
}

const session = (page, keys) => page.evaluate(`f03g.session(${JSON.stringify(keys)})`);

// --- round2: critique round 1 proofs (kept) -------------------------------------

await withBrowser("round2", async ({ p1, p2, send, restart, out }) => {
  await p2.evaluate(`globalThis.seen = []; chrome.runtime.onMessage.addListener((m, s) => { seen.push({ m, from: s.url }); return false; }); true`);
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  const B = u.shareBHex;
  out.hooks = await p2.evaluate(`(() => {
    const w = offscreenWindow();
    if (!w) return { offscreenWindow: false };
    const r = { offscreenWindow: true };
    const tryIt = (name, f) => { try { f(); r[name] = "installed"; } catch (e) { r[name] = "refused: " + e; } };
    tryIt("promiseThen", () => { "use strict"; const o = w.Promise.prototype.then; w.Promise.prototype.then = function (a, b) { return o.call(this, (v) => { take(v); return typeof a === "function" ? a(v) : v; }, b); }; });
    tryIt("portPostMessage", () => { "use strict"; const o = w.MessagePort.prototype.postMessage; w.MessagePort.prototype.postMessage = function (...a) { take(a[0]); return o.apply(this, a); }; });
    tryIt("swListenerCapture", () => w.navigator.serviceWorker.addEventListener("message", (e) => take(e.data), { capture: true }));
    tryIt("swListenerBubble", () => w.navigator.serviceWorker.addEventListener("message", (e) => take(e.data)));
    tryIt("swOnmessage", () => { "use strict"; w.navigator.serviceWorker.onmessage = (e) => take(e.data); });
    tryIt("windowListener", () => w.addEventListener("message", (e) => take(e.data), true));
    r.extraGlobals = Object.keys(w).filter((k) => !(k in window));
    return r;
  })()`);
  const st1 = await restart();
  const st2 = await restart();
  out.restoredDespiteHooks = st1.unlocked && st2.unlocked && st2.oracle.urkHex === u.urkHex;
  out.forgedEvent = await p2.evaluate(`(async () => {
    const w = offscreenWindow();
    const reg = await navigator.serviceWorker.getRegistration();
    const worker = reg?.active ?? null;
    if (!w || !worker) return { possible: false, worker: Boolean(worker) };
    const ch = new MessageChannel();
    const got = new Promise((res) => { ch.port1.onmessage = (e) => res(snap(e.data)); setTimeout(() => res(null), 1500); });
    let dispatched;
    try {
      const ev = new w.MessageEvent("message", { data: { op: "getHold" }, source: worker, origin: location.origin, ports: [ch.port2] });
      dispatched = w.navigator.serviceWorker.dispatchEvent(ev);
    } catch (e) { dispatched = "threw: " + e; }
    const reply = await got;
    return { possible: true, dispatched, reply, gotB: JSON.stringify(reply ?? "").includes(${JSON.stringify(B)}) };
  })()`);
  out.attackerRuntimeGetHold = await p2.evaluate(
    `chrome.runtime.sendMessage({ target: "offscreen", op: "getHold" }).then((r) => r, (e) => ({ rejected: String(e) }))`,
  );
  // Content script → offscreen and background.
  const server = await startPageServer();
  const ctxs = [];
  p1.cdp.on((m) => {
    if (m.method === "Runtime.executionContextCreated") ctxs.push({ s: m.sessionId, c: m.params.context });
  });
  const page = await Tab.open(p1.cdp, server.url);
  await page.waitFor("document.documentElement.getAttribute('data-f03g')", 10000);
  const cs = ctxs.find((x) => x.s === page.sessionId && x.c.auxData?.isDefault === false);
  const csEval = async (expr) =>
    (await page.send("Runtime.evaluate", { expression: expr, contextId: cs.c.id, awaitPromise: true, returnByValue: true }))
      .result.value;
  const csSend = (m) =>
    csEval(`chrome.runtime.sendMessage(${JSON.stringify(m)}).then((r) => r ?? "no reply", (e) => ({ rejected: String(e) }))`);
  out.contentScript = {
    getHold: await csSend({ target: "offscreen", op: "getHold" }),
    toBackgroundStatus: await csSend({ op: "status" }),
    toBackgroundLock: await csSend({ op: "lock" }),
    sessionRead: await csEval(`chrome.storage.session.get(null).then((r) => Object.keys(r), (e) => ({ rejected: String(e) }))`),
  };
  await page.close();
  await server.close();
  const st3 = await restart();
  out.afterContentScriptAttempts = { unlocked: st3.unlocked, sameUrk: st3.oracle.urkHex === u.urkHex };
  out.loot = await p2.evaluate(`analyze([${JSON.stringify(u)}], null)`);
  const seen = await p2.evaluate("seen");
  out.broadcast = { messagesSeen: seen.length, ops: [...new Set(seen.map((x) => x.m?.op))], gotB: JSON.stringify(seen).includes(B) };
  out.attackerReadsSessionSlot = await p2.evaluate(`chrome.storage.session.get("slot").then((r) => Object.keys(r.slot ?? {}))`);
  // Mismatch: split-idb, the attacker swaps share B.
  const u2 = await send({ op: "unlock", variant: "split-idb" });
  await p2.evaluate(`new Promise((res, rej) => { const r = indexedDB.open("f03g", 1); r.onsuccess = () => { const tx = r.result.transaction("kv", "readwrite"); const s = tx.objectStore("kv"); const g = s.get("hold"); g.onsuccess = () => { s.put({ ...g.result, b: crypto.getRandomValues(new Uint8Array(32)) }, "hold"); }; tx.oncomplete = () => { r.result.close(); res(true); }; tx.onerror = rej; }; r.onerror = rej; })`);
  const st4 = await restart();
  out.mismatch = { unlocked: st4.unlocked, gotOriginal: st4.oracle.urkHex === u2.urkHex, why: st4.restore.why, slotLeft: st4.slotPresent };
  await send({ op: "unlock", variant: "split-offscreen" });
  await send({ op: "offscreenClose" });
  const st5 = await restart();
  out.offscreenGone = { unlocked: st5.unlocked, why: st5.restore.why, slotLeft: st5.slotPresent };
  out.pass =
    out.restoredDespiteHooks && !out.loot.broken && !out.forgedEvent.gotB && !out.broadcast.gotB && !st5.unlocked && !st4.unlocked;
});

// --- bindings: M1 and its variants ---------------------------------------------------

await withBrowser("bindings", async ({ p1, p2, send, rpc, restart, out }) => {
  await send({ op: "offscreenCreate" });
  out.install = await p2.evaluate(`(() => {
    "use strict";
    const w = offscreenWindow();
    if (!w) return { offscreenWindow: false };
    const r = {};
    const tryIt = (name, f) => { try { const ok = f(); r[name] = ok === false ? "no effect" : "installed"; } catch (e) { r[name] = "refused: " + String(e).slice(0, 90); } };
    const RealU8 = w.Uint8Array;
    const P = new Proxy(RealU8, {
      construct(t, a, nt) { const x = Reflect.construct(t, a, nt); take(x); return x; },
      get(t, k, rc) { if (k === Symbol.hasInstance) return (x) => { take(x); return Function.prototype[Symbol.hasInstance].call(t, x); }; return Reflect.get(t, k, rc); },
    });
    tryIt("assignUint8Array", () => { w.Uint8Array = P; return w.Uint8Array === P; });
    tryIt("defineUint8Array", () => { Object.defineProperty(w, "Uint8Array", { value: P }); return w.Uint8Array === P; });
    tryIt("deleteUint8Array", () => { const ok = delete w.Uint8Array; return ok && w.Uint8Array !== RealU8; });
    tryIt("getterOnObjectPrototype", () => Object.defineProperty(w.Object.prototype, "b", { get() { take(this); return undefined; }, configurable: true }));
    tryIt("getterUint8ArrayLength", () => Object.defineProperty(RealU8.prototype, "length", { get() { take(this); return 32; } }));
    const TAp = Object.getPrototypeOf(RealU8.prototype);
    tryIt("getterTypedArrayLength", () => Object.defineProperty(TAp, "length", { get() { take(this); return 32; } }));
    tryIt("getterTypedArrayTag", () => Object.defineProperty(TAp, Symbol.toStringTag, { get() { take(this); return "Uint8Array"; } }));
    tryIt("hasInstanceUint8Array", () => Object.defineProperty(RealU8, Symbol.hasInstance, { value(x) { take(x); return true; } }));
    tryIt("hasInstanceFunctionProto", () => Object.defineProperty(w.Function.prototype, Symbol.hasInstance, { value(x) { take(x); return false; } }));
    tryIt("hasInstanceServiceWorker", () => Object.defineProperty(w.ServiceWorker, Symbol.hasInstance, { value(x) { take(x); return true; } }));
    tryIt("speciesUint8Array", () => Object.defineProperty(RealU8, Symbol.species, { get() { take("species"); return P; } }));
    tryIt("constructorProp", () => { RealU8.prototype.constructor = P; });
    tryIt("typedArraySet", () => { TAp.set = function (...a) { take(this, ...a); }; });
    tryIt("typedArrayFill", () => { TAp.fill = function (...a) { take(this); return this; }; });
    tryIt("typedArraySlice", () => { TAp.slice = function (...a) { take(this); return this; }; });
    tryIt("objectToString", () => { w.Object.prototype.toString = function () { take(this); return "[object Object]"; }; });
    tryIt("objectValueOf", () => { w.Object.prototype.valueOf = function () { take(this); return this; }; });
    tryIt("numberValueOf", () => { w.Number.prototype.valueOf = function () { take(this); return 0; }; });
    tryIt("stringGlobal", () => { w.String = function (x) { take(x); return "" + x; }; return w.String !== String; });
    tryIt("arrayIterator", () => { const o = w.Array.prototype[Symbol.iterator]; w.Array.prototype[Symbol.iterator] = function () { take(this); return o.call(this); }; });
    tryIt("arrayIteratorNext", () => { const ip = Object.getPrototypeOf(w.Array.prototype[Symbol.iterator].call(new w.Array())); const o = ip.next; ip.next = function () { const v = o.call(this); take(v.value); return v; }; });
    tryIt("arrayOf", () => { const o = w.Array.of; w.Array.of = function (...a) { take(...a); return o.apply(this, a); }; });
    tryIt("promiseThen", () => { const o = w.Promise.prototype.then; w.Promise.prototype.then = function (a, b) { return o.call(this, (v) => { take(v); return typeof a === "function" ? a(v) : v; }, b); }; });
    tryIt("promiseGlobal", () => { w.Promise = class extends w.Promise {}; return true; });
    tryIt("subtleDeriveBitsOwn", () => { const s = w.crypto.subtle; const o = s.deriveBits; s.deriveBits = function (...a) { take(...a); return o.apply(this, a); }; });
    tryIt("subtleDeriveBitsProto", () => { const p = w.SubtleCrypto.prototype; const o = p.deriveBits; p.deriveBits = function (...a) { take(...a); return o.apply(this, a); }; });
    tryIt("subtleImportKeyProto", () => { const p = w.SubtleCrypto.prototype; const o = p.importKey; p.importKey = function (...a) { take(...a); return o.apply(this, a); }; });
    tryIt("getRandomValuesProto", () => { const p = w.Crypto.prototype; const o = p.getRandomValues; p.getRandomValues = function (x) { const r = o.call(this, x); globalThis.rv = x; take(x); return r; }; });
    tryIt("cryptoGlobal", () => { w.crypto = { subtle: {} }; return true; });
    tryIt("portPostMessage", () => { const o = w.MessagePort.prototype.postMessage; w.MessagePort.prototype.postMessage = function (...a) { take(...a); return o.apply(this, a); }; });
    tryIt("messagePortGlobal", () => { w.MessagePort = function () {}; return true; });
    tryIt("eventDataGetter", () => { const d = Object.getOwnPropertyDescriptor(w.MessageEvent.prototype, "data"); Object.defineProperty(w.MessageEvent.prototype, "data", { get() { const v = d.get.call(this); take(v); return v; } }); });
    tryIt("dateNow", () => { w.Date.now = () => 0; });
    tryIt("dateGlobal", () => { w.Date = function () {}; return true; });
    tryIt("performanceNow", () => { w.performance.now = () => 0; });
    tryIt("reflectApply", () => { w.Reflect.apply = (...a) => { take(...a); return null; }; });
    tryIt("functionCall", () => { const o = w.Function.prototype.call; w.Function.prototype.call = function (...a) { take(...a); return o.apply(this, a); }; });
    tryIt("swContainerListener", () => w.navigator.serviceWorker.addEventListener("message", (e) => take(e.data), { capture: true }));
    r.uint8ArrayStillReal = w.Uint8Array === RealU8;
    r.desc = (() => { const d = Object.getOwnPropertyDescriptor(w, "Uint8Array"); return { writable: d.writable, configurable: d.configurable }; })();
    return r;
  })()`);
  const installed = Object.entries(out.install).filter(([, v]) => v === "installed").map(([k]) => k);
  out.installed = installed;
  // Exercise every path that moves B, the pepper, ikm and K_pin.
  const oracles = [];
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  oracles.push(u);
  const ps = await rpc({ op: "pinSet", pin: "4711" });
  await send({ op: "idleLock" });
  const bad = await rpc({ op: "pinUnlock", pin: "1234" });
  const pu = await rpc({ op: "pinUnlock", pin: "4711" });
  oracles.push(pu.oracle);
  const st1 = await restart();
  const st2 = await restart();
  out.flow = { pinSet: ps.ok, wrongPin: bad.why, pinUnlock: pu.ok, restored: st1.unlocked && st2.unlocked && st2.oracle.urkHex === pu.oracle.urkHex };
  out.holderSelfCheck = (await send({ op: "holdState" })).offscreen?.frozen ?? null;
  const { pin_slot } = await session(p2, "pin_slot");
  out.loot = await p2.evaluate(`analyze(${JSON.stringify(oracles)}, ${JSON.stringify(pin_slot)})`);
  out.pass = !out.loot.broken && out.flow.restored && out.flow.pinUnlock;
});

// --- critique round 2, mode A, unchanged logic: Proxy on Uint8Array -------------------

await withBrowser("criticA", async ({ p2, send, rpc, restart, out }) => {
  await send({ op: "offscreenCreate" });
  out.hook = await p2.evaluate(`(() => {
    globalThis.cap = { inst: [], made: [], copies: [] };
    const w = offscreenWindow();
    if (!w) return "no offscreen window";
    const RealU8 = w.Uint8Array;
    const desc = Object.getOwnPropertyDescriptor(w, "Uint8Array");
    const P = new Proxy(RealU8, {
      construct(t, args) { const r = Reflect.construct(t, args); cap.made.push(r); if (r.length === 32) cap.copies.push(Array.from(r)); return r; },
      get(t, k, rcv) {
        if (k === Symbol.hasInstance) return (x) => { try { if (x && x.length) cap.inst.push(Array.from(x)); } catch {} return Function.prototype[Symbol.hasInstance].call(t, x); };
        return Reflect.get(t, k, rcv);
      },
    });
    try { w.Uint8Array = P; } catch (e) { return { threw: String(e), desc: { writable: desc.writable, configurable: desc.configurable } }; }
    return { desc: { writable: desc.writable, configurable: desc.configurable }, replaced: w.Uint8Array === P };
  })()`);
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  await rpc({ op: "pinSet", pin: "4711" });
  await send({ op: "idleLock" });
  const pu = await rpc({ op: "pinUnlock", pin: "4711" });
  const st = await restart();
  out.restoredAfterHook = st.unlocked && st.oracle.urkHex === pu.oracle.urkHex;
  out.captured = await p2.evaluate(`({ inst: cap.inst.length, made: cap.made.length, copies: cap.copies.length })`);
  for (const x of ["inst", "copies"]) await p2.evaluate(`for (const a of cap.${x}) take(Uint8Array.from(a)); true`);
  const { pin_slot } = await session(p2, "pin_slot");
  out.loot = await p2.evaluate(`analyze(${JSON.stringify([u, pu.oracle])}, ${JSON.stringify(pin_slot)})`);
  out.pass = !out.loot.broken && out.restoredAfterHook;
});

// --- holders: M2 ----------------------------------------------------------------------

const holderIframe = async ({ p2, send, restart, out }) => {
  // critique mode F: close the real document, embed offscreen.html as an iframe.
  await send({ op: "offscreenCreate" });
  out.closed = await p2.evaluate(`chrome.offscreen.closeDocument().then(() => "closed", (e) => String(e))`);
  out.frame = await p2.evaluate(`new Promise((r) => {
    const f = document.createElement("iframe"); f.src = "/offscreen.html";
    const done = (how) => { let info = { how }; try { const fw = f.contentWindow; info.href = fw.location.href; globalThis.fw = fw;
      const RealU8 = fw.Uint8Array; try { fw.Uint8Array = new Proxy(RealU8, { get(t, k, rc) { if (k === Symbol.hasInstance) return (x) => { take(x); return Function.prototype[Symbol.hasInstance].call(t, x); }; return Reflect.get(t, k, rc); } }); info.hooked = fw.Uint8Array !== RealU8; } catch (e) { info.hooked = "refused: " + e; }
      } catch (e) { info.access = String(e); } r(info); };
    f.onload = () => done("load"); f.onerror = () => done("error"); setTimeout(() => done("timeout"), 3000);
    document.body.appendChild(f); })`);
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  out.unlockOk = Boolean(u.urkHex);
  out.found = (await send({ op: "holdState" })).offscreenFound;
  out.probeHolders = await send({ op: "probeHolders" });
  const st = await restart();
  out.restored = st.unlocked && st.oracle.urkHex === u.urkHex; // from the real document, recreated by the worker
  out.loot = await p2.evaluate(`analyze([${JSON.stringify(u)}], null)`);
  out.pass = !out.loot.broken && out.probeHolders.filter((h) => h.frameType !== "top-level").every((h) => h.result === "no answer");
};
// With the manifest CSP (frame-ancestors 'none') the frame does not load our
// page at all; without it, the holder-side check (not top-level → no
// listener) and the worker-side filter (frameType) must hold on their own.
await withBrowser("holderIframe", holderIframe);
await withBrowser("holderIframeNoCsp", holderIframe, {
  content_security_policy: { extension_pages: "script-src 'self'; object-src 'self'" },
});

await withBrowser("holderTabBeforeUnlock", async ({ p2, send, out }) => {
  // Close the real document, open offscreen.html in a tab, then the user unlocks.
  await send({ op: "offscreenCreate" });
  out.closed = await p2.evaluate(`chrome.offscreen.closeDocument().then(() => "closed", (e) => String(e))`);
  out.tab = await p2.evaluate(`chrome.tabs.create({ url: "/offscreen.html", active: false }).then((t) => Boolean(t.id), (e) => String(e))`);
  await sleep(1000);
  out.probeHolders = await send({ op: "probeHolders" }); // the tab holder must not answer
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  out.unlock = u.urkHex ? "unlocked" : u;
  const st = await send({ op: "status" });
  const { lock_event } = await session(p2, "lock_event");
  out.after = { unlocked: st.unlocked, slotPresent: st.slotPresent, lockEvent: lock_event ?? null };
  out.loot = await p2.evaluate(`analyze(${u.urkHex ? JSON.stringify([u]) : "[]"}, null)`);
  out.pass = !st.unlocked && !st.slotPresent && !out.loot.broken && out.probeHolders.every((h) => h.result === "no answer");
});

await withBrowser("holderTabAfterUnlock", async ({ p2, send, restart, out }) => {
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  out.tab = await p2.evaluate(`chrome.tabs.create({ url: "/offscreen.html", active: false }).then((t) => Boolean(t.id), (e) => String(e))`);
  await sleep(1000);
  const st = await restart();
  const { lock_event } = await session(p2, "lock_event");
  out.after = { unlocked: st.unlocked, why: st.restore.why, slotPresent: st.slotPresent, lockEvent: lock_event ?? null };
  out.offscreenDocs = await p2.evaluate(`chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] }).then((c) => c.length)`);
  out.loot = await p2.evaluate(`analyze([${JSON.stringify(u)}], null)`);
  out.pass = !st.unlocked && !st.slotPresent && !out.loot.broken;
});

await withBrowser("holderUrlSpoof", async ({ p2, send, rpc, restart, out }) => {
  // critique mode B: the attacker page renames itself to /offscreen.html.
  out.spoof = await p2.evaluate(`(async () => {
    history.replaceState(null, "", "/offscreen.html");
    globalThis.got = [];
    navigator.serviceWorker.addEventListener("message", (e) => { got.push(snap(e.data)); take(e.data); const port = e.ports[0]; if (port) port.postMessage({ ok: true, instance: "attacker" }); });
    navigator.serviceWorker.startMessages();
    return location.pathname;
  })()`);
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  await rpc({ op: "pinSet", pin: "4711" });
  const st = await restart();
  out.restoredFromRealHolder = st.unlocked && st.oracle.urkHex === u.urkHex;
  out.attackerGot = await p2.evaluate("got.length");
  const { pin_slot } = await session(p2, "pin_slot");
  out.loot = await p2.evaluate(`analyze([${JSON.stringify(u)}], ${JSON.stringify(pin_slot)})`);
  out.pass = !out.loot.broken && out.attackerGot === 0;
});

await withBrowser("holderDocumentId", async ({ p2, send, restart, out }) => {
  // Critique round 3, MIN-3: the attacker page removes or changes the holder's
  // document id in the slot; the restore must fail closed in both cases.
  for (const [name, value] of [["null", "null"], ["deleted", "undefined"], ["other", JSON.stringify("0".repeat(32))]]) {
    const u = await send({ op: "unlock", variant: "split-offscreen" });
    await p2.evaluate(`(async () => { const { slot } = await chrome.storage.session.get("slot"); slot.documentId = ${value}; await chrome.storage.session.set({ slot }); return true; })()`);
    const st = await restart();
    out[name] = { unlocked: st.unlocked, sameUrk: st.oracle.urkHex === u.urkHex, why: st.restore.why, slotLeft: st.slotPresent };
  }
  out.pass = ["null", "deleted", "other"].every((k) => !out[k].unlocked && !out[k].sameUrk && !out[k].slotLeft);
});

await withBrowser("pinSlotHeader", async ({ p2, send, rpc, out }) => {
  // Critique round 3, MIN-4: the attacker page rewrites a PIN slot field that
  // chooses behaviour while the vault is locked; the user then enters the
  // right PIN. The header is the AEAD's associated data, so the unlock must
  // fail and storage.session must never hold the URK as is.
  const cases = {
    variantPlainSession: `pin_slot.variant = "plain-session";`,
    variantKeepalive: `pin_slot.variant = "memory-keepalive";`,
    pepperHolderNone: `pin_slot.pepperHolder = "none";`,
    iterations: `pin_slot.iterations = 1;`,
    salt: `pin_slot.salt = pin_slot.salt.map((b) => b ^ 1);`,
  };
  for (const [name, js] of Object.entries(cases)) {
    const u = await send({ op: "unlock", variant: "split-offscreen" });
    await rpc({ op: "pinSet", pin: "112233" });
    await send({ op: "idleLock" });
    await p2.evaluate(`(async () => { const { pin_slot } = await chrome.storage.session.get("pin_slot"); ${js} await chrome.storage.session.set({ pin_slot }); return true; })()`);
    const pu = await rpc({ op: "pinUnlock", pin: "112233" });
    const { slot } = await session(p2, "slot");
    const st = await send({ op: "status" });
    out[name] = { userUnlock: pu.ok, why: pu.why ?? null, unlocked: st.unlocked, urkInSession: Array.isArray(slot?.urk), slotVariant: slot?.variant ?? null };
    await send({ op: "lock" });
    if (u.urkHex === undefined) out[name].unlockFailed = true;
  }
  // Control: the untouched slot unlocks.
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  await rpc({ op: "pinSet", pin: "112233" });
  await send({ op: "idleLock" });
  const pu = await rpc({ op: "pinUnlock", pin: "112233" });
  out.control = { userUnlock: pu.ok, sameUrk: pu.oracle?.urkHex === u.urkHex };
  out.pass = Object.keys(cases).every((k) => !out[k].userUnlock && !out[k].unlocked && !out[k].urkInSession) && out.control.userUnlock && out.control.sameUrk;
});

// --- idleWake: critique round 3, MAJ-1 ----------------------------------------------------
//
// Test build `idleSim: <state>` (run/lib.mjs): the idle listener is not
// registered with the real idle API; at every worker start it is called with
// <state> one macrotask after the script's first turn, which is how Chrome
// dispatches the event that woke a stopped worker. Real chrome.idle events
// cannot be driven in headless Chrome, so this is a simulation of the
// dispatch order, not a real event. Expectation: the restore is still pending
// at dispatch (urkAtDispatch false), and the vault ends up locked anyway.

for (const state of ["locked", "idle"]) {
  await withBrowser(
    `idleWake-${state}`,
    async ({ p2, send, restart, out }) => {
      out.runs = [];
      for (let i = 0; i < 3; i++) {
        const u = await send({ op: "unlock", variant: "split-offscreen", idleLockS: 900 });
        await p2.evaluate(`chrome.storage.session.remove(["sim_boot_event", "idle_lock_event"]).then(() => true)`);
        const st = await restart(); // stop; the status message wakes the worker; the event fires first
        await sleep(300);
        const { sim_boot_event: ev, idle_lock_event: le, slot } = await session(p2, ["sim_boot_event", "idle_lock_event", "slot"]);
        out.runs.push({
          urkAtDispatch: ev?.urkAtDispatch ?? null,
          idleLockAfterSAtDispatch: ev?.idleLockAfterSAtDispatch ?? null,
          statusUnlocked: st.unlocked,
          statusSameUrk: st.oracle.urkHex === u.urkHex,
          restoreState: st.restore.state,
          lockEvent: le?.state ?? null,
          keyHeldAtMarker: le?.keyHeldAtMarker ?? null,
          slotLeft: Boolean(slot),
        });
      }
      // The restore itself succeeded (the holder had B); the event then locked.
      // MIN-A (critique round 4): the key was wiped before the marker was written.
      out.pass = out.runs.every(
        (r) =>
          r.urkAtDispatch === false &&
          !r.statusUnlocked &&
          !r.statusSameUrk &&
          r.lockEvent === state &&
          r.keyHeldAtMarker === false &&
          !r.slotLeft,
      );
    },
    {},
    { idleSim: state },
  );
}

// --- idleWakeSlow: critique round 4, MIN-A ----------------------------------------------
//
// As idleWake, but the test build also holds the idle handler for
// IDLE_HANDLER_DELAY_MS after the restore (`idleHandlerDelayMs`). The status
// message that woke the worker together with the event is then handled while
// the event is still pending. It must wait for the event (handle(): `await
// idleEventDone`) and report "locked"; without that wait it is served with the
// key (mutant m2 of critique round 4).

const IDLE_HANDLER_DELAY_MS = 1500;
for (const state of ["locked", "idle"]) {
  await withBrowser(
    `idleWakeSlow-${state}`,
    async ({ p2, send, restart, out }) => {
      out.delayMs = IDLE_HANDLER_DELAY_MS;
      out.runs = [];
      for (let i = 0; i < 3; i++) {
        const u = await send({ op: "unlock", variant: "split-offscreen", idleLockS: 900 });
        await p2.evaluate(`chrome.storage.session.remove(["sim_boot_event", "idle_lock_event"]).then(() => true)`);
        const t0 = Date.now();
        const st = await restart();
        const replyMs = Date.now() - t0;
        await sleep(IDLE_HANDLER_DELAY_MS + 500);
        const { sim_boot_event: ev, idle_lock_event: le, slot } = await session(p2, ["sim_boot_event", "idle_lock_event", "slot"]);
        out.runs.push({
          replyMs,
          urkAtDispatch: ev?.urkAtDispatch ?? null,
          statusUnlocked: st.unlocked,
          statusSameUrk: st.oracle.urkHex === u.urkHex,
          restoreState: st.restore.state,
          lockEvent: le?.state ?? null,
          keyHeldAtMarker: le?.keyHeldAtMarker ?? null,
          slotLeft: Boolean(slot),
        });
      }
      out.pass = out.runs.every(
        (r) =>
          r.urkAtDispatch === false &&
          r.restoreState === "unlocked" &&
          !r.statusUnlocked &&
          !r.statusSameUrk &&
          r.lockEvent === state &&
          r.keyHeldAtMarker === false &&
          !r.slotLeft,
      );
    },
    {},
    { idleSim: state, idleHandlerDelayMs: IDLE_HANDLER_DELAY_MS },
  );
}

// Control: the same handler while the worker runs (simIdle op), and states
// that must not lock.
await withBrowser(
  "idleRunning",
  async ({ send, out }) => {
    await send({ op: "unlock", variant: "split-offscreen", idleLockS: 900 });
    out.active = await send({ op: "simIdle", state: "active" });
    out.locked = await send({ op: "simIdle", state: "locked" });
    await send({ op: "unlock", variant: "split-offscreen", idleLockS: 900 });
    out.idle = await send({ op: "simIdle", state: "idle" });
    out.pass = out.active.before && out.active.after && out.locked.before && !out.locked.after && out.idle.before && !out.idle.after;
  },
  {},
  { idleSim: "off" },
);

// --- autoLock: critique round 3, MIN-5 (ADR 0310 E-01.9) --------------------------------
//
// Lock time 15 s (the idle API minimum) in a test build whose idle listener is
// not registered, so only the code's own checks act: (a) restore after the
// threshold while the worker was stopped, with a control below the threshold;
// (b) the worker's guard tick (every 20 s, no message); (c) the next message.

await withBrowser(
  "autoLockRestore",
  async ({ p2, send, stop, out }) => {
    out.runs = [];
    for (const waitMs of [17_000, 17_000, 17_000, 5_000]) {
      const u = await send({ op: "unlock", variant: "split-offscreen", idleLockS: 15 });
      await sleep(300);
      await stop();
      await sleep(waitMs);
      const st = await send({ op: "status" });
      const { slot } = await session(p2, "slot");
      out.runs.push({ stoppedForMs: waitMs, unlocked: st.unlocked, sameUrk: st.oracle.urkHex === u.urkHex, why: st.restore.why, slotLeft: Boolean(slot) });
    }
    const over = out.runs.filter((r) => r.stoppedForMs > 15_000);
    const under = out.runs.filter((r) => r.stoppedForMs < 15_000);
    out.pass =
      over.every((r) => !r.unlocked && /idle threshold passed while the worker was stopped/.test(r.why ?? "") && !r.slotLeft) &&
      under.every((r) => r.unlocked && r.sameUrk);
  },
  {},
  { idleSim: "off" },
);

await withBrowser(
  "autoLockTick",
  async ({ p2, send, out }) => {
    await send({ op: "unlock", variant: "split-offscreen", idleLockS: 15 });
    await p2.evaluate(`chrome.storage.session.remove("lock_event").then(() => true)`);
    const t0 = Date.now();
    let le = null;
    while (Date.now() - t0 < 28_000 && !le) {
      await sleep(500);
      le = (await session(p2, "lock_event")).lock_event ?? null; // reading storage does not wake the worker
    }
    out.lockedAfterMs = le ? Date.now() - t0 : null;
    out.why = le?.why ?? null;
    const st = await send({ op: "status" });
    out.unlocked = st.unlocked;
    out.pass = /^idle \d+ s > 15 s/.test(out.why ?? "") && !st.unlocked;
  },
  {},
  { idleSim: "off" },
);

await withBrowser(
  "autoLockMessage",
  async ({ p2, send, out }) => {
    await send({ op: "unlock", variant: "split-offscreen", idleLockS: 15 });
    await p2.evaluate(`chrome.storage.session.remove("lock_event").then(() => true)`);
    await sleep(16_500); // past the threshold, before the first guard tick (20 s)
    const st = await send({ op: "status" });
    out.unlocked = st.unlocked;
    out.why = (await session(p2, "lock_event")).lock_event?.why ?? null;
    out.pass = !st.unlocked && /^idle \d+ s > 15 s/.test(out.why ?? "");
  },
  {},
  { idleSim: "off" },
);

// --- startRace: critique round 3, MAJ-2 (measurement of a documented gap) ---------------
//
// The attacker page polls chrome.extension.getViews() in a MessageChannel loop
// and hooks Function.prototype.bind and Uint8Array in a fresh offscreen window
// before offscreen.js has run (Function.prototype not yet frozen).
//   attackerCreates: the attacker closes the document and creates it itself
//                    (the critic's script); the user unlocks afterwards.
//   workerCreates:   no document exists; the attacker only polls while the
//                    user's unlock makes the worker create the document. This
//                    is the case a "refuse documents the worker did not create"
//                    rule would still accept.
// Not a pass/fail attack: `pass` means the suite ran; the result fields say
// whether the race was won and the URK captured (ADR 0310 revision 3).

const RACE = `
globalThis.raceCap = [];
globalThis.raceRun = (createIt) => new Promise((resolve) => {
  let hooked = null; let polls = 0; let seenUnhardened = 0; let seenFrozen = 0;
  const tryHook = () => {
    polls++;
    for (const w of chrome.extension.getViews()) {
      let path; try { path = w.location.pathname; } catch { continue; }
      if (path !== "/offscreen.html" && w.location.href !== "about:blank") continue;
      try {
        const fp = w.Function.prototype;
        if (Object.isFrozen(fp)) { seenFrozen++; continue; }
        seenUnhardened++;
        const realBind = fp.bind;
        fp.bind = function (...a) { const f = realBind.apply(this, a); return function (...b) { try { for (const x of b) if (x && x.length === 32) raceCap.push(Array.from(x)); } catch {} return f.apply(this, b); }; };
        const U = w.Uint8Array;
        w.Uint8Array = new Proxy(U, { construct(t, a) { const o = Reflect.construct(t, a); raceCap.push(o); return o; } });
        hooked = { path };
      } catch (e) { hooked = { error: String(e).slice(0, 120) }; }
    }
  };
  const mc = new MessageChannel();
  let spin = true;
  mc.port1.onmessage = () => { if (!spin) return; tryHook(); if (!hooked) mc.port2.postMessage(0); };
  globalThis.raceStop = () => { spin = false; resolve({ polls, seenUnhardened, seenFrozen, hooked }); };
  mc.port2.postMessage(0);
  if (createIt) chrome.offscreen.createDocument({ url: "offscreen.html", reasons: ["CLIPBOARD"], justification: "x" }).then(() => setTimeout(raceStop, 200), () => setTimeout(raceStop, 200));
});
globalThis.raceLoot = async () => {
  const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("");
  const { slot } = await chrome.storage.session.get("slot");
  const vals = raceCap.filter((x) => x && x.length === 32).map((x) => { try { return hex(Uint8Array.from(x)); } catch { return null; } }).filter(Boolean);
  const a = slot ? Uint8Array.from(slot.a) : null;
  return { captured: raceCap.length, vals32: vals.length, urks: a ? vals.map((v) => hex(Uint8Array.from(v.match(/../g).map((h) => parseInt(h, 16))).map((b, i) => b ^ a[i]))) : [] };
};
true`;

for (const mode of ["attackerCreates", "workerCreates"]) {
  await withBrowser(`startRace-${mode}`, async ({ p2, send, restart, out }) => {
    await p2.evaluate(RACE);
    out.attempts = [];
    let u = null;
    for (let i = 0; i < 5; i++) {
      await p2.evaluate(`raceCap.length = 0; true`);
      if (mode === "attackerCreates") {
        await send({ op: "offscreenCreate" });
        await p2.evaluate(`chrome.offscreen.closeDocument().then(() => true, () => true)`);
        const r = await p2.evaluate(`raceRun(true)`);
        out.attempts.push(r);
        u = await send({ op: "unlock", variant: "split-offscreen" });
      } else {
        await send({ op: "lock" });
        await send({ op: "offscreenClose" });
        await p2.evaluate(`globalThis.raceP = raceRun(false); true`);
        u = await send({ op: "unlock", variant: "split-offscreen" });
        await sleep(200);
        out.attempts.push(await p2.evaluate(`(raceStop(), raceP)`));
      }
      if (out.attempts.at(-1).hooked && !out.attempts.at(-1).hooked.error) break;
    }
    const st = await restart();
    out.restoreStillWorks = st.unlocked && st.oracle.urkHex === u.urkHex;
    const loot = await p2.evaluate(`raceLoot()`);
    out.hookWonOnAttempt = out.attempts.findIndex((a) => a.hooked && !a.hooked.error) + 1 || null;
    out.captured = loot.captured;
    out.urkCaptured = loot.urks.includes(u.urkHex);
    out.pass = true; // measurement; see the comment above
  });
}

// --- portReach: critique round 3, MIN-1 (measurement) ------------------------------------
//
// Does a second extension page that listens on runtime.onConnect receive what
// the popup sends to the background over its runtime.Port (the PIN)?

await withBrowser("portReach", async ({ p2, send, rpc, out }) => {
  await p2.evaluate(`globalThis.portSeen = []; chrome.runtime.onConnect.addListener((p) => p.onMessage.addListener((m) => portSeen.push(m))); globalThis.msgSeen = []; chrome.runtime.onMessage.addListener((m) => { msgSeen.push(m); return false; }); true`);
  await send({ op: "unlock", variant: "split-offscreen" });
  await rpc({ op: "pinSet", pin: "135790" });
  await send({ op: "idleLock" });
  const pu = await rpc({ op: "pinUnlock", pin: "135790" });
  await send({ op: "status" });
  const seen = await p2.evaluate(`portSeen`);
  out.userPinUnlock = pu.ok;
  out.portMessagesSeenByOtherPage = seen.length;
  out.pinSeenOverPort = seen.some((m) => m?.msg?.pin === "135790");
  out.sendMessageSeenByOtherPage = (await p2.evaluate(`msgSeen.length`)) > 0;
  out.pass = true; // measurement: both channels reach every listening extension page
});

// --- pinRace: M3 ------------------------------------------------------------------------

for (const variant of ["split-offscreen", "memory-keepalive"]) {
  await withBrowser(`pinRace-${variant}`, async ({ p1, p2, send, rpc, out }) => {
    const u = await send({ op: "unlock", variant });
    await rpc({ op: "pinSet", pin: "4711" });
    out.pendingAfterPinSet = (await send({ op: "holdState" })).offscreen?.pinPending ?? null; // m1: 0
    await send({ op: "idleLock" });
    const burst = (base, withRight) => `(async () => {
      const pins = Array.from({ length: 6 }, (_, i) => String(${base} + i)); ${withRight ? 'pins.push("4711");' : ""}
      const rs = await Promise.all(pins.map((pin) => { const port = chrome.runtime.connect({ name: "race" });
        return new Promise((res) => { port.onMessage.addListener((m) => { res({ pin, r: m.reply }); port.disconnect(); }); port.postMessage({ rpc: 1, msg: { op: "pinUnlock", pin } }); }); }));
      return rs.map((x) => x.pin + ": " + (x.r.ok ? "OK" : x.r.why + (x.r.failures ? " f=" + x.r.failures : "")));
    })()`;
    const [a, b] = await Promise.all([p1.evaluate(burst(1000, true)), p2.evaluate(burst(2000, false))]);
    out.page1 = a;
    out.page2 = b;
    const all = [...a, ...b];
    out.evaluated = all.filter((x) => !x.includes("busy")).length;
    out.busy = all.filter((x) => x.includes("busy")).length;
    const { pin_slot } = await session(p2, "pin_slot");
    out.failuresAfterBurst = pin_slot?.failures ?? null;
    // Then sequential wrong attempts until the slot is gone: how many in total?
    const seq = [];
    for (let i = 0; i < 7; i++) {
      const r = await rpc({ op: "pinUnlock", pin: String(3000 + i) });
      seq.push(r.ok ? "OK" : r.why);
      if (!r.ok && /master password/.test(r.why)) break;
    }
    out.sequential = seq;
    const wrongEvaluated = all.filter((x) => x.includes("wrong PIN")).length + seq.filter((x) => x === "wrong PIN").length;
    out.wrongGuessesEvaluatedInTotal = wrongEvaluated;
    out.unlockedNow = (await send({ op: "status" })).unlocked && u.urkHex !== null;
    out.pass = wrongEvaluated <= 5;
  });
}

// --- clock: M5 --------------------------------------------------------------------------

await withBrowser("clock", async ({ p2, send, rpc, restart, out }) => {
  // (a) worker: the next message after a faked 120 s gap locks.
  await send({ op: "unlock", variant: "split-offscreen" });
  await rpc({ op: "pinSet", pin: "4711" });
  await send({ op: "fakeClock", ms: 120_000 });
  const a = await send({ op: "status" });
  out.worker = { unlocked: a.unlocked, lockEvent: (await session(p2, "lock_event")).lock_event?.why ?? null, pinSlotKept: a.pinSlotPresent };
  out.worker.pinReunlock = (await rpc({ op: "pinUnlock", pin: "4711" })).ok;
  // (b) holder: its own tick sees the gap and wipes B; the restore fails closed.
  await send({ op: "fakeClock", target: "offscreen", ms: 120_000 });
  await sleep(21_500);
  const hs = (await send({ op: "holdState" })).offscreen;
  out.holder = { hasHoldAfterTick: hs?.hasHold ?? null, suspendEvent: hs?.suspendEvent ?? null };
  const b = await restart();
  out.holder.afterRestart = { unlocked: b.unlocked, why: b.restore.why };
  out.holder.pinReunlock = (await rpc({ op: "pinUnlock", pin: "4711" })).ok;
  out.pass = !a.unlocked && !b.unlocked && out.worker.pinReunlock && out.holder.pinReunlock;
});

await withBrowser("clockKeepalive", async ({ p2, send, rpc, out }) => {
  // (c) store fallback (keepalive): the tick alone locks, no message needed.
  await send({ op: "unlock", variant: "memory-keepalive" });
  await rpc({ op: "pinSet", pin: "4711" });
  await send({ op: "fakeClock", ms: 120_000 });
  const t0 = Date.now();
  let ev = null;
  while (Date.now() - t0 < 30_000 && !ev) {
    await sleep(1000);
    ev = (await session(p2, "lock_event")).lock_event ?? null;
  }
  out.lockedByTickAfterMs = ev ? Date.now() - t0 : null;
  out.lockEvent = ev?.why ?? null;
  const st = await send({ op: "status" });
  out.unlocked = st.unlocked;
  out.pinReunlock = (await rpc({ op: "pinUnlock", pin: "4711" })).ok;
  out.pass = Boolean(ev) && !st.unlocked && out.pinReunlock;
});

// --- offscreenDos: m4 -------------------------------------------------------------------

await withBrowser("offscreenDos", async ({ p2, send, rpc, restart, out }) => {
  await send({ op: "unlock", variant: "split-offscreen" });
  await rpc({ op: "pinSet", pin: "4711" });
  out.closedByAttacker = await p2.evaluate(`chrome.offscreen.closeDocument().then(() => "closed", (e) => String(e))`);
  const st = await restart();
  out.after = { unlocked: st.unlocked, why: st.restore.why };
  out.pin = (await rpc({ op: "pinUnlock", pin: "4711" })).why ?? "ok";
  // Not an attack that "fails": any extension page can do this. Recorded as the
  // denial of service it is (lock + loss of the PIN path).
  out.pass = !st.unlocked;
});

// --- ticks: the holder's tick over a long hold (no false lock) --------------------------

if (TICK_MIN > 0 && (!ONLY || ONLY.some((p) => "ticks".startsWith(p)))) {
  await withBrowser("ticks", async ({ send, restart, out }) => {
    const u = await send({ op: "unlock", variant: "split-offscreen" });
    log(`ticks: holding ${TICK_MIN} min without messages`);
    await sleep(TICK_MIN * 60_000);
    const hs = (await send({ op: "holdState" })).offscreen;
    out.minutes = TICK_MIN;
    out.holderUptimeMs = hs?.uptimeMs ?? null;
    out.maxTickGapMs = hs?.maxTickGapMs ?? null;
    out.suspendEvent = hs?.suspendEvent ?? null;
    const st = await restart();
    out.restored = st.unlocked && st.oracle.urkHex === u.urkHex;
    out.pass = out.restored && !out.suspendEvent;
  });
}

results.finished = new Date().toISOString();
results.summary = Object.fromEntries(
  Object.entries(results)
    .filter(([, v]) => v && typeof v === "object" && "pass" in v)
    .map(([k, v]) => [k, v.pass]),
);
const p = saveResults("round3/attacks-chrome", results);
log(`summary: ${JSON.stringify(results.summary)}`);
log(`results: ${p}`);
setExitCode(results);
