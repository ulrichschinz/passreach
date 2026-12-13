// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g (BX-1) probe background: Chrome MV3 service worker and Firefox MV3
// event page, same file. It stands in for the background that will host the
// Rust/WASM core; `urk` below stands in for the URK held in WASM memory.
//
// Test-only shortcuts, never to be copied into E-01:
// - replies carry an `oracle` object (URK, shares, hold id) so that the
//   runner can check restores and search the disk for the exact bytes;
// - the `tamper` op corrupts one half on purpose (fail-closed tests);
// - PBKDF2 stands in for Argon2id in the PIN slot (WebCrypto has no Argon2);
// - the idle lock is off unless the unlock message sets `idleLockS`, so that
//   lifetime experiments are not cut short by the machine's real idle state
//   (E-01 default: 15 min, `IDLE_LOCK_DEFAULT_S`);
// - `fakeClock` shifts the wall clock to simulate a machine that slept.
//
// Round 3 (critique round 2): the whole script is one closure (nothing is a
// global: in Firefox every extension page reaches this window through
// `runtime.getBackgroundPage()`), and at the end of the first turn the realm's
// intrinsics are frozen and its global bindings locked (`hardenRealm`), so a
// page cannot replace `crypto.subtle.decrypt`, `Uint8Array` or a function of
// ours after the first turn. Round 4 (critique round 3, MAJ-2, MIN-2): this
// gives no bar against script in an extension page. In Firefox such a page
// wakes the unloaded event page while polling `getBackgroundPage()` and hooks
// the realm before `hardenRealm` runs (measured: URK captured at the next PIN
// unlock, attacks-firefox.mjs `startRace`); the `browser` namespace is not
// hardened at all (`namespace`). Kept as evidence; ADR 0310 revision 3 does
// not require it for E-01.

(() => {
"use strict";
const api = globalThis.browser ?? globalThis.chrome;
const HAS_OFFSCREEN = typeof api.offscreen !== "undefined";
const T_SCRIPT = performance.now();
const BOOT_AT = Date.now();
const INSTANCE = crypto.randomUUID();
const enc = (s) => new TextEncoder().encode(s);
const HOLD_CHECK_INFO = enc("passreach/v1/hold-check"); // label to be registered in the spec
const PIN_INFO = enc("passreach/v1/pin-unlock");
const PIN_ITERATIONS = 100_000; // PBKDF2 stand-in for Argon2id(m = 64 MiB)
const PIN_MAX_FAILURES = 5;
const KEEPALIVE_MS = 20_000;
const IDLE_LOCK_DEFAULT_S = 900; // spec: 15 min (protocol §11.4); the probe leaves it off unless asked
// Suspend / clock-gap guard (M5): a guard tick later than GAP_MS, or a
// divergence of wall clock (Date.now) and monotonic clock (performance.now)
// by more than SKEW_MS, means the machine slept or the process was frozen.
const TICK_MS = KEEPALIVE_MS;
const GAP_FACTOR = 3;
const GAP_MS = GAP_FACTOR * TICK_MS;
const SKEW_MS = 10_000;

let urk = null; // Uint8Array(32) while unlocked: the "WASM memory" copy
let keepalive = null; // interval id while the keepalive runs
let counter = 0; // in-memory state, to show what a restart loses
const openPorts = new Set();

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const xor = (a, b) => a.map((v, i) => v ^ b[i]);
// storage.session (Chrome) stores JSON, so bytes are kept as number arrays
// there; in memory they are Uint8Arrays that are wiped after use.
const toStore = (u8) => Array.from(u8);
const fromStore = (arr) => (Array.isArray(arr) ? Uint8Array.from(arr) : null);
function ctEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
const wipe = (...xs) => xs.forEach((x) => x?.fill?.(0));

async function holdCheck(k) {
  const ikm = await crypto.subtle.importKey("raw", k, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-512", salt: new Uint8Array(0), info: HOLD_CHECK_INFO },
    ikm,
    256,
  );
  return new Uint8Array(bits);
}

// --- IndexedDB (rejected fallback split-idb; disk-residual measurements) ------

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("f03g", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("kv");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function idbOp(mode, fn) {
  const db = await idb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("kv", mode);
      const req = fn(tx.objectStore("kv"));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}
const idbGet = (k) => idbOp("readonly", (s) => s.get(k));
const idbPut = (k, v) => idbOp("readwrite", (s) => s.put(v, k));
const idbDel = (k) => idbOp("readwrite", (s) => s.delete(k));

// --- Offscreen document (Chrome only): point-to-point channel ----------------
//
// runtime.sendMessage is a broadcast to every extension page, so the share
// does not travel that way. The worker finds the offscreen document among its
// window clients and posts to it with a MessageChannel; the document answers
// only messages whose source is this extension's service worker.

//
// Round 3 (M2): an extension page can close the real document and embed
// offscreen.html as an iframe, or open it in a tab; both show up in
// clients.matchAll with the exact URL. So a client is accepted only if it is
// top-level, it is the only one with that URL, and runtime.getContexts lists
// exactly one OFFSCREEN_DOCUMENT with that URL (whose documentId is recorded
// with share B). Anything else: fail closed (wipe, lock, close the document).

const OFFSCREEN_URL = api.runtime.getURL("offscreen.html");
async function offscreenClient() {
  if (!HAS_OFFSCREEN) return { client: null };
  const docs = await api.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
  const all = await self.clients.matchAll({ includeUncontrolled: true, type: "window" });
  const tops = all.filter((c) => c.url === OFFSCREEN_URL && c.frameType === "top-level");
  const nested = all.filter((c) => c.url === OFFSCREEN_URL && c.frameType !== "top-level").length;
  if (docs.length === 0 && tops.length === 0) return { client: null, nested };
  if (docs.length === 1 && tops.length === 0) return { client: null, pending: true, nested };
  if (docs.length !== 1 || tops.length !== 1 || docs[0].documentUrl !== OFFSCREEN_URL)
    return { client: null, ambiguous: { offscreenDocs: docs.length, topLevelClients: tops.length, nested } };
  return { client: tops[0], documentId: docs[0].documentId, nested };
}
let ambiguousEvents = 0;
async function failAmbiguous(found) {
  // More than one candidate holder: trust none. Wipe the URK and share A,
  // close the real document (with B and the pepper), drop the PIN slot.
  ambiguousEvents += 1;
  wipeUrk();
  stopKeepalive();
  await api.storage.session.remove(["slot", "pin_slot"]);
  await api.storage.session.set({ lock_event: { why: "ambiguous offscreen holder", found, at: Date.now(), instance: INSTANCE } });
  try {
    await api.offscreen.closeDocument();
  } catch {
    // none open
  }
}
async function toOffscreen(msg, transfer = []) {
  const found = await offscreenClient();
  if (found.ambiguous) {
    await failAmbiguous(found.ambiguous);
    return { error: "ambiguous-offscreen" };
  }
  const client = found.client;
  if (!client) return { error: "no-offscreen" };
  const ch = new MessageChannel();
  const reply = new Promise((resolve) => {
    ch.port1.onmessage = (e) => {
      ch.port1.close();
      resolve(e.data);
    };
  });
  client.postMessage(msg, [ch.port2, ...transfer]);
  const r = await Promise.race([reply, new Promise((res) => setTimeout(() => res({ error: "offscreen-timeout" }), 3000))]);
  return r && typeof r === "object" ? { ...r, documentId: found.documentId } : r;
}
async function ensureOffscreen(reason = "CLIPBOARD") {
  const found = await offscreenClient();
  if (found.ambiguous) {
    await failAmbiguous(found.ambiguous);
    throw new Error("ambiguous offscreen holder");
  }
  if (!found.client && !found.pending) {
    try {
      await api.offscreen.createDocument({
        url: "offscreen.html",
        reasons: [reason],
        // Honest wording: since Chrome 157 the worker can write the clipboard
        // itself, so the document's real job here is holding memory.
        justification:
          "Holds one half of the vault key in memory so that a service-worker restart does not lock the vault, and runs the clipboard-clear timer (PassReach F-03g spike).",
      });
    } catch (e) {
      if (!String(e).includes("single offscreen")) throw e;
    }
  }
  for (let i = 0; i < 50; i++) {
    const r = await toOffscreen({ op: "ping" });
    if (r?.instance) return r;
    await new Promise((res) => setTimeout(res, 20));
  }
  throw new Error("offscreen document did not answer");
}

// --- Keepalive (Firefox choice; Chrome fallback if the store rejects offscreen)

// The same interval is the guard tick (M5). In Chrome's split-offscreen design
// the worker runs a guard tick without any API call (it must not keep the
// worker alive); the offscreen holder has its own tick.

let clockOffsetMs = 0; // test only (fakeClock)
const wallNow = () => Date.now() + clockOffsetMs;
let lastTick = null; // { wall, mono } while a guard tick runs
let lastActivity = Date.now(); // wall clock of the last user activity seen
let guardTicks = 0;

function gapCheck() {
  if (!lastTick) return null;
  const wall = wallNow();
  const mono = performance.now();
  const dWall = wall - lastTick.wall;
  const dMono = mono - lastTick.mono;
  lastTick = { wall, mono };
  const skew = dWall - dMono;
  if (dWall > GAP_MS || dMono > GAP_MS) return `clock gap: ${Math.round(dWall)} ms wall, ${Math.round(dMono)} ms monotonic since the last guard tick (limit ${GAP_MS})`;
  if (Math.abs(skew) > SKEW_MS) return `clock divergence: wall − monotonic = ${Math.round(skew)} ms since the last guard tick`;
  return null;
}
function idleCheck() {
  if (!idleLockAfterS) return null;
  const idleMs = wallNow() - lastActivity;
  return idleMs > idleLockAfterS * 1000 ? `idle ${Math.round(idleMs / 1000)} s > ${idleLockAfterS} s since the last activity` : null;
}
async function guardLock(why) {
  await api.storage.session.set({ lock_event: { why, at: Date.now(), instance: INSTANCE } });
  await idleLock();
}
async function guardTick(withApi) {
  guardTicks += 1;
  if (!urk) return;
  const why = gapCheck() ?? idleCheck();
  if (why) return guardLock(why);
  if (withApi && idleLockAfterS && api.idle?.queryState) {
    // Poll as well: an idle event can be missed (sleep, page restarted).
    const state = await api.idle.queryState(Math.max(15, idleLockAfterS));
    if (state === "active") lastActivity = wallNow();
    else return guardLock(`idle API reports ${state}`);
  }
}

function startKeepalive(withApi) {
  stopKeepalive();
  lastTick = { wall: wallNow(), mono: performance.now() };
  // withApi: an extension API call resets the idle timer of the event page /
  // worker (keepalive). The tick writes a heartbeat to storage.session.
  let n = 0;
  keepalive = setInterval(async () => {
    n += 1;
    if (withApi) await api.storage.session.set({ ka: { instance: INSTANCE, n, at: Date.now() } });
    await guardTick(withApi);
  }, TICK_MS);
  keepaliveApi = withApi;
}
let keepaliveApi = false;
function stopKeepalive() {
  if (keepalive !== null) clearInterval(keepalive);
  keepalive = null;
  keepaliveApi = false;
  lastTick = null;
}

// --- Key-holding variants ---------------------------------------------------
//
// Every variant keeps `urk` in this context's memory while it is alive. They
// differ in what survives a background restart:
//   plain-session     control: URK in storage.session as is (violates the rule)
//   split-offscreen   Chrome choice: A in storage.session, B in the offscreen document
//   memory-keepalive  Firefox choice, Chrome fallback: URK only here, kept alive
//   split-memory      A in storage.session, B only here, no keepalive (locks)
//   split-idb         rejected fallback: A in storage.session, B in IndexedDB (disk)
//
// For the split variants storage.session holds { a, holdId, check } with
// check = HKDF-SHA-512(URK, info = "passreach/v1/hold-check"); the holder keeps
// { b, holdId }. A restore is accepted only if both hold ids and the check
// match (constant-time compare); otherwise both halves are deleted.

async function unlockWith(k, variant, idleLockS = 0) {
  await clearHold();
  stopKeepalive();
  const holdId = rand(16);
  const oracle = { variant, urkHex: hex(k), holdIdHex: hex(holdId) };
  let slot;
  if (variant === "plain-session") {
    slot = { variant, urk: toStore(k) };
  } else if (variant === "memory-keepalive") {
    slot = { variant, holdId: toStore(holdId) }; // no key material: only "was unlocked"
    startKeepalive(true);
  } else {
    const a = rand(32);
    const b = xor(k, a);
    oracle.shareAHex = hex(a);
    oracle.shareBHex = hex(b);
    let documentId = null;
    if (variant === "split-offscreen") {
      await ensureOffscreen();
      const r = await toOffscreen({ op: "putHold", b, holdId: holdId.slice() }, [b.buffer]);
      if (!r?.ok) throw new Error(`offscreen putHold: ${JSON.stringify(r)}`);
      documentId = r.documentId ?? null;
    } else if (variant === "split-idb") {
      await idbPut("hold", { b, holdId: holdId.slice() });
    } else if (variant === "split-memory") {
      memHold = { b, holdId: holdId.slice() };
    } else {
      throw new Error(`unknown variant ${variant}`);
    }
    slot = { variant, a: toStore(a), holdId: toStore(holdId), check: toStore(await holdCheck(k)), documentId };
    wipe(a);
    if (HAS_OFFSCREEN) startKeepalive(false); // guard tick only, no API call
  }
  lastActivity = wallNow();
  await api.storage.session.set({ slot, last_activity: lastActivity });
  urk = k;
  idleLockAfterS = idleLockS;
  if (idleLockS) api.idle?.setDetectionInterval?.(idleLockS);
  await api.storage.session.set({ idle_lock_s: idleLockS });
  return oracle;
}
let memHold = null; // split-memory: { b, holdId } only in this context

// m3: the URK copy is zeroed, not only dropped. (storage.session copies are
// JSON number arrays inside the browser process and cannot be zeroed from
// here; see RESULTS.md §11.)
function wipeUrk() {
  if (urk) urk.fill(0);
  urk = null;
}
async function clearHold() {
  wipeUrk();
  stopKeepalive();
  if (memHold) wipe(memHold.b, memHold.holdId);
  memHold = null;
  await api.storage.session.remove("slot");
  if ((await offscreenClient()).client) await toOffscreen({ op: "wipeHold" });
  await idbDel("hold");
}

// Idle lock and manual lock: the vault locks, the PIN slot (and, in Chrome,
// the pepper in the offscreen document) stays for a fast re-unlock. The
// keepalive stops (owner decision), so the event page / worker unloads on its
// own; the PIN slot in storage.session survives that.
async function idleLock() {
  await clearHold();
}
// Full lock (browser start, update, "forget PIN", 5 PIN failures): also the PIN slot.
async function fullLock() {
  await clearHold();
  await dropPinSlot();
}

let restoreInfo = { state: "pending" };
async function failClosed(why) {
  await clearHold();
  return why;
}
async function restore() {
  const t0 = performance.now();
  const { slot } = await api.storage.session.get("slot");
  let k = null;
  let why = "no slot";
  if (!slot) {
    // Orphan cleanup: a share B (offscreen or IndexedDB) without its half.
    why = await failClosed("no slot");
  } else {
    try {
      if (slot.variant === "plain-session") {
        k = fromStore(slot.urk);
      } else if (slot.variant === "memory-keepalive" || slot.variant === "split-memory") {
        why = await failClosed("in-memory part lost with the previous background instance");
      } else {
        let hold = null;
        if (slot.variant === "split-offscreen") {
          const r = await toOffscreen({ op: "getHold" });
          hold = r?.b ? r : null;
          if (!hold) why = `share B unavailable: ${r?.error ?? "empty"}`;
          // MIN-3 (critique round 3): a missing document id fails closed too;
          // an extension page could otherwise null it to skip the binding.
          else if (typeof slot.documentId !== "string" || !slot.documentId || r.documentId !== slot.documentId) {
            wipe(hold.b);
            hold = null;
            why = slot.documentId ? "offscreen document changed since the unlock" : "no offscreen document id in the slot";
          }
        } else if (slot.variant === "split-idb") {
          hold = (await idbGet("hold")) ?? null;
          if (!hold) why = "no share B in IndexedDB";
        }
        const a = fromStore(slot.a);
        if (hold && !ctEqual(fromStore(slot.holdId), hold.holdId)) why = "hold id mismatch";
        else if (hold && a) {
          const cand = xor(a, hold.b);
          if (ctEqual(await holdCheck(cand), fromStore(slot.check))) k = cand;
          else {
            wipe(cand);
            why = "check value mismatch";
          }
        }
        wipe(a, hold?.b);
        // M5: a restore after the idle threshold has passed is an idle lock.
        const { last_activity: la = 0, idle_lock_s: ils = 0 } = await api.storage.session.get(["last_activity", "idle_lock_s"]);
        if (k && ils && wallNow() - la > ils * 1000) {
          wipe(k);
          k = null;
          why = `idle threshold passed while the worker was stopped (${Math.round((wallNow() - la) / 1000)} s)`;
        }
        if (!k) why = await failClosed(why);
      }
    } catch (e) {
      why = await failClosed(`error: ${e}`);
    }
  }
  urk = k;
  ({ idle_lock_s: idleLockAfterS = 0, last_activity: lastActivity = Date.now() } = await api.storage.session.get([
    "idle_lock_s",
    "last_activity",
  ]));
  if (k && HAS_OFFSCREEN) startKeepalive(false);
  restoreInfo = {
    state: k ? "unlocked" : "locked",
    variant: slot?.variant ?? null,
    why: k ? null : why,
    restoreMs: performance.now() - t0,
    sinceScriptStartMs: performance.now() - T_SCRIPT,
  };
}
const restored = restore();

// --- PIN slot (08 §10.1 / spec §11.2), peppered where a holder exists --------
//
// The PIN slot lives in storage.session: AES-GCM(K_pin, URK) with a failure
// counter; 5 failures delete it (spec). It survives a background restart, so
// "background died" means locked + PIN re-unlock, not master password.
//
//   Chrome (split-offscreen):  K_pin = HKDF-SHA-512(ikm = KDF(PIN, salt),
//       salt = pepper, info = "passreach/v1/pin-unlock"). The 32-byte pepper
//       exists only in the offscreen document, which does the HKDF step itself
//       and counts unconfirmed derivations; storage.session alone (slot + PIN
//       slot) therefore cannot be brute-forced offline.
//   Firefox and the Chrome store fallback (memory-keepalive): no memory place
//       outlives the background, so there is no pepper: salt = empty. This is
//       the plain spec design (Argon2id(PIN) only); offline guessing against a
//       storage.session dump is bounded by Argon2id alone.

async function pinIkm(pin, salt) {
  const base = await crypto.subtle.importKey("raw", enc(pin.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PIN_ITERATIONS }, base, 256),
  );
}
const aesKey = (raw) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);

// MIN-4 (critique round 3): the AEAD's associated data is the slot header, as
// in SCR-06 change 1 (`aad = enc(PinSlotHeader)`, the slot without `failures`
// and the ciphertext). Here the header is a JSON array of the fields that
// choose behaviour (variant, pepper holder, pepper id, salt, iterations) under
// a fixed prefix; E-01 uses the spec's CBOR. Rewriting any of them makes the
// right PIN fail like a wrong one, so no behaviour is chosen by a field that
// the decryption did not authenticate.
function pinAad(s) {
  return enc(
    `passreach/f03g/pin-slot\n${JSON.stringify([s.variant, s.pepperHolder, s.pepperId ?? null, s.salt, s.iterations])}`,
  );
}

// Returns the AES-GCM key or { error } (pepper gone or attempts exhausted).
async function pinKey(pin, s) {
  const ikm = await pinIkm(pin, fromStore(s.salt));
  if (s.pepperHolder === "offscreen") {
    const r = await toOffscreen({ op: "pinDerive", id: fromStore(s.pepperId), ikm }, [ikm.buffer]);
    if (!r?.k) return { error: r?.error ?? "no pepper" };
    const key = await aesKey(r.k);
    wipe(r.k);
    return { key };
  }
  const hk = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  wipe(ikm);
  const raw = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-512", salt: new Uint8Array(0), info: PIN_INFO }, hk, 256),
  );
  const key = await aesKey(raw);
  wipe(raw);
  return { key };
}

// M3: one PIN operation at a time. A second one while another is in flight is
// rejected (not queued): the failure counter is a read-modify-write in
// storage.session, and parallel attempts all read the same count.
let pinBusy = false;
async function pinExclusive(fn) {
  if (pinBusy) return { ok: false, why: "busy: another PIN attempt is in progress" };
  pinBusy = true;
  try {
    return await fn();
  } finally {
    pinBusy = false;
  }
}

async function pinSet(pin) {
  if (!urk) throw new Error("locked");
  const { slot } = await api.storage.session.get("slot");
  const holder = slot?.variant === "split-offscreen" ? "offscreen" : "none";
  const s = { variant: slot.variant, pepperHolder: holder, salt: toStore(rand(16)), iterations: PIN_ITERATIONS, failures: 0 };
  if (holder === "offscreen") {
    const r = await toOffscreen({ op: "pepperNew" });
    if (!r?.id) throw new Error(`pepperNew: ${JSON.stringify(r)}`);
    s.pepperId = toStore(r.id);
  }
  const { key, error } = await pinKey(pin, s);
  if (!key) throw new Error(`pinSet: ${error}`);
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: pinAad(s) }, key, urk));
  await api.storage.session.set({ pin_slot: { ...s, iv: toStore(iv), ct: toStore(ct) } });
  // m1: the derivation above counted as an unconfirmed attempt in the holder.
  if (holder === "offscreen") await toOffscreen({ op: "pinOk" });
  return { ok: true, pepperHolder: holder, oracle: { pinCtHex: hex(ct) } };
}

async function pinUnlock(pin) {
  const t0 = performance.now();
  const { pin_slot: s } = await api.storage.session.get("pin_slot");
  if (!s) return { ok: false, why: "no PIN slot: master password" };
  // Count the attempt before trying it, so that killing the background in
  // the middle does not give a free guess.
  const failures = (s.failures ?? 0) + 1;
  if (failures > PIN_MAX_FAILURES) {
    await dropPinSlot();
    return { ok: false, why: "too many attempts: master password" };
  }
  await api.storage.session.set({ pin_slot: { ...s, failures } });
  const { key, error } = await pinKey(pin, s);
  if (!key) {
    await dropPinSlot();
    return { ok: false, why: `PIN path closed (${error}): master password` };
  }
  let k;
  try {
    k = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromStore(s.iv), additionalData: pinAad(s) }, key, fromStore(s.ct)),
    );
  } catch {
    if (failures >= PIN_MAX_FAILURES) await dropPinSlot();
    return { ok: false, why: "wrong PIN", failures, ms: performance.now() - t0 };
  }
  if (s.pepperHolder === "offscreen") await toOffscreen({ op: "pinOk" });
  await api.storage.session.set({ pin_slot: { ...s, failures: 0 } });
  const oracle = await unlockWith(k, s.variant, idleLockAfterS);
  return { ok: true, oracle, ms: performance.now() - t0 };
}
async function dropPinSlot() {
  await api.storage.session.remove("pin_slot");
  if ((await offscreenClient()).client) await toOffscreen({ op: "wipePepper" });
}

// --- Firefox system-lock substitute -----------------------------------------
//
// Firefox's idle API never reports "locked" (see RESULTS.md), so while the
// vault is unlocked the detection interval is short and "idle" locks it.
// E-01 default: the spec's 15 min (IDLE_LOCK_DEFAULT_S) or the user's setting,
// passed to idle.setDetectionInterval; the spike sets it per unlock. The event
// is not the only check: the guard tick polls idle.queryState and compares
// clocks, and every message checks the time since the last activity (M5).
//
// Round 4 (critique round 3, MAJ-1): an idle or system-lock event is often the
// event that wakes a stopped worker. At that moment `urk` and `idleLockAfterS`
// are still empty, because the restore (a storage.session read and the holder
// round trip) has not finished. The handler therefore waits for the restore
// and decides afterwards; every message waits for the pending event handling
// too (see `handle`), so no message can use a key that an event was about to
// lock. The idleWakeSlow suites (critique round 4, MIN-A) hold the handler
// after the restore so that a message is served while the event is pending.
let idleLockAfterS = 0;
let idleEventDone = Promise.resolve();
function onIdleState(state) {
  idleEventDone = idleEventDone.then(async () => {
    await restored;
    // @f03g-idle-handler-delay (test build `idleHandlerDelayMs` waits here)
    if (state === "active") {
      lastActivity = wallNow();
      return;
    }
    // Probe only: "locked" is ignored while the idle lock is off (idleLockAfterS
    // 0, see the header), so a real screen lock cannot end a lifetime test.
    // E-01 locks on "locked" always (protocol §11.4).
    // Round 5 (critique round 4, MIN-A): wipe first, then write the marker, so
    // that no await lies between the decision and the wipe.
    // `keyHeldAtMarker` (probe only) shows the order to the runner.
    if (urk && idleLockAfterS && (state === "idle" || state === "locked")) {
      await idleLock();
      await api.storage.session.set({ idle_lock_event: { state, at: Date.now(), instance: INSTANCE, keyHeldAtMarker: urk !== null } });
    }
  }).catch(() => {});
  return idleEventDone;
}
// Test builds (run/lib.mjs, option `idleSim`) replace the next line, so that the
// machine's real idle state cannot interfere, and fire `onIdleState` at the
// worker start the way Chrome dispatches the event that woke the worker.
api.idle?.onStateChanged?.addListener(onIdleState); // @f03g-idle-registration

// --- Observation helpers ----------------------------------------------------

(async () => {
  const { boot_log = [] } = await api.storage.session.get("boot_log");
  boot_log.push({ instance: INSTANCE, at: BOOT_AT });
  await api.storage.session.set({ boot_log });
})();

api.runtime.onSuspend?.addListener(() => {
  api.storage.session.set({ last_suspend: { instance: INSTANCE, at: Date.now() } });
});

api.runtime.onInstalled.addListener((d) => {
  const rec = { reason: d.reason, previousVersion: d.previousVersion ?? null, at: Date.now() };
  api.storage.session.set({ installed: rec });
  api.storage.local.set({ installed: rec });
  // Orphan cleanup: a share B in IndexedDB without its storage.session half.
  idbDel("hold");
});
api.runtime.onStartup?.addListener(() => idbDel("hold"));

api.alarms.onAlarm.addListener(async (alarm) => {
  const { alarm_log = [] } = await api.storage.session.get("alarm_log");
  alarm_log.push({ name: alarm.name, instance: INSTANCE, at: Date.now() });
  await api.storage.session.set({ alarm_log });
});

// A task that runs without extension API calls (timers only), or one that
// calls the storage API every `apiEveryMs`.
function longTask(id, ms, apiEveryMs) {
  const t0 = Date.now();
  api.storage.session.set({ [`long_${id}`]: { started: t0, instance: INSTANCE, done: null } });
  let ticks = 0;
  const tick = async () => {
    if (Date.now() - t0 >= ms) {
      await api.storage.session.set({ [`long_${id}`]: { started: t0, instance: INSTANCE, done: Date.now(), ticks } });
      return;
    }
    ticks += 1;
    if (apiEveryMs) await api.storage.session.get(`long_${id}`);
    setTimeout(tick, apiEveryMs || 1000);
  };
  setTimeout(tick, apiEveryMs || 1000);
}

async function quota() {
  const res = { QUOTA_BYTES: api.storage.session.QUOTA_BYTES ?? null };
  const chunk = "x".repeat(1024 * 1024 - 64);
  let i = 0;
  for (; i < 40; i++) {
    try {
      await api.storage.session.set({ [`q_${i}`]: chunk });
    } catch (e) {
      res.error = String(e?.message ?? e);
      break;
    }
  }
  res.chunksWritten = i;
  res.bytesInUse = api.storage.session.getBytesInUse ? await api.storage.session.getBytesInUse(null) : null;
  await api.storage.session.remove(Array.from({ length: i + 1 }, (_, j) => `q_${j}`));
  return res;
}

// Test-only: corrupt one half, to show that restore fails closed.
async function tamper(what) {
  const { slot } = await api.storage.session.get("slot");
  if (what === "shareA") {
    await api.storage.session.set({ slot: { ...slot, a: toStore(rand(32)) } });
  } else if (what === "holdB" || what === "holdId") {
    if (slot.variant === "split-offscreen") return toOffscreen({ op: "tamper", what });
    const h = await idbGet("hold");
    if (what === "holdB") h.b = rand(32);
    else h.holdId = rand(16);
    await idbPut("hold", h);
  } else if (what === "documentIdNull" || what === "documentIdOther") {
    // MIN-3: the holder binding in storage.session removed or pointed elsewhere.
    await api.storage.session.set({ slot: { ...slot, documentId: what === "documentIdNull" ? null : "0".repeat(32) } });
  } else if (what === "closeOffscreen") {
    await api.offscreen.closeDocument();
  }
  return { ok: true };
}

// --- Message router (extension pages only) ----------------------------------

const ownOrigin = api.runtime.getURL("");
async function handle(msg) {
  // Every message waits for the restore, so that a failing restore cannot
  // wipe a fresh unlock that raced it.
  await restored;
  // MAJ-1: an idle/system-lock event that arrived first is applied first.
  await idleEventDone;
  // M5: before the key is used, lock if the machine slept or the idle
  // threshold passed since the last activity; only then count this message
  // as activity.
  if (urk) {
    const why = gapCheck() ?? idleCheck();
    if (why) await guardLock(why);
  }
  lastActivity = wallNow();
  api.storage.session.set({ last_activity: lastActivity });
  switch (msg.op) {
    case "ping":
      return { instance: INSTANCE, bootAt: BOOT_AT, uptimeMs: Date.now() - BOOT_AT, hasOffscreen: HAS_OFFSCREEN, harden: hardenReport };
    case "unlock":
      return unlockWith(rand(32), msg.variant, msg.idleLockS ?? 0);
    case "idleLock":
      await idleLock();
      return { ok: true };
    case "lock":
      await fullLock();
      return { ok: true };
    case "status": {
      const { slot, pin_slot } = await api.storage.session.get(["slot", "pin_slot"]);
      return {
        instance: INSTANCE,
        bootAt: BOOT_AT,
        unlocked: urk !== null,
        oracle: { urkHex: urk ? hex(urk) : null },
        variant: slot?.variant ?? null,
        idleLockS: idleLockAfterS,
        restore: restoreInfo,
        slotPresent: Boolean(slot),
        pinSlotPresent: Boolean(pin_slot),
        keepalive: keepalive !== null && keepaliveApi,
        guardTick: keepalive !== null,
        guardTicks,
        clockOffsetMs,
        ambiguousEvents,
        counter,
        openPorts: openPorts.size,
      };
    }
    case "holdState":
      return {
        offscreen: (await offscreenClient()).client ? await toOffscreen({ op: "ping" }) : null,
        offscreenFound: HAS_OFFSCREEN ? await offscreenClient().then(({ client, ...r }) => ({ ...r, client: Boolean(client) })) : null,
        idbHold: (await idbGet("hold")) !== undefined,
      };
    case "pinSet":
      return pinExclusive(() => pinSet(msg.pin));
    case "pinUnlock":
      return pinExclusive(() => pinUnlock(msg.pin));
    case "probeHolders": {
      // Test only: ping EVERY window client with the offscreen URL, bypassing
      // the worker-side filter, to show that a holder outside the real
      // offscreen document does not answer (holder-side check, M2).
      const all = await self.clients.matchAll({ includeUncontrolled: true, type: "window" });
      const out = [];
      for (const c of all.filter((x) => x.url === OFFSCREEN_URL)) {
        const ch = new MessageChannel();
        const got = new Promise((res) => {
          ch.port1.onmessage = (e) => res(e.data?.instance ? "answered" : "replied without instance");
          setTimeout(() => res("no answer"), 1000);
        });
        c.postMessage({ op: "ping" }, [ch.port2]);
        out.push({ frameType: c.frameType, result: await got });
      }
      return out;
    }
    case "simIdle": {
      // Test only: deliver an idle-API state change while the worker runs
      // (the waking case is covered by the `idleSim` test build).
      const before = urk !== null;
      await onIdleState(msg.state);
      return { before, after: urk !== null };
    }
    case "fakeClock": // test only: pretend the machine slept for msg.ms
      if (msg.target === "offscreen") return toOffscreen({ op: "fakeClock", ms: msg.ms });
      clockOffsetMs += msg.ms;
      return { ok: true, clockOffsetMs };
    case "tamper":
      return tamper(msg.what);
    case "bump":
      counter += 1;
      return { counter, instance: INSTANCE };
    case "alarm":
      await api.alarms.create(msg.name, { delayInMinutes: msg.delayInMinutes });
      return { ok: true };
    case "longTask":
      longTask(msg.id, msg.ms, msg.apiEveryMs);
      return { ok: true, instance: INSTANCE };
    case "quota":
      return quota();
    case "setAccessLevel":
      if (!api.storage.session.setAccessLevel) return { supported: false };
      await api.storage.session.setAccessLevel({ accessLevel: msg.level });
      return { supported: true, level: msg.level };
    case "markers":
      await api.storage.session.set({ marker_session: msg.session });
      await api.storage.local.set({ marker_local: msg.local });
      await idbPut("marker_idb", msg.idb);
      return { ok: true };
    case "offscreenCreate":
      await ensureOffscreen(msg.reason);
      return { ok: true };
    case "offscreenClose":
      if ((await offscreenClient()).client) await api.offscreen.closeDocument();
      return { ok: true };
    case "idleApi": {
      const out = {
        present: Boolean(api.idle),
        state: api.idle ? await api.idle.queryState(15) : null,
        setDetectionInterval: typeof api.idle?.setDetectionInterval,
        defaultLockS: IDLE_LOCK_DEFAULT_S,
      };
      if (!api.idle) return out;
      // Limits of the API: values below 15 s, and the 15 min default.
      const probe = async (f) => {
        try {
          const r = await f();
          return { ok: true, result: r ?? null };
        } catch (e) {
          return { ok: false, error: String(e?.message ?? e) };
        }
      };
      out.queryState5 = await probe(() => api.idle.queryState(5));
      out.queryState900 = await probe(() => api.idle.queryState(IDLE_LOCK_DEFAULT_S));
      out.setDetectionInterval5 = await probe(() => api.idle.setDetectionInterval(5));
      out.setDetectionInterval900 = await probe(() => api.idle.setDetectionInterval(IDLE_LOCK_DEFAULT_S));
      api.idle.setDetectionInterval(idleLockAfterS || 60);
      return out;
    }
    default:
      throw new Error(`unknown op ${msg.op}`);
  }
}

// One-shot messages: a broadcast to every extension page that listens.
api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== api.runtime.id || !String(sender.url ?? "").startsWith(ownOrigin)) {
    sendResponse({ error: "sender not allowed" });
    return false;
  }
  handle(msg).then(sendResponse, (e) => sendResponse({ error: String(e?.stack ?? e) }));
  return true;
});

// Port: NOT point to point (critique round 3, MIN-1). runtime.connect from an
// extension page reaches every extension page (and the background) that has an
// onConnect listener when the port opens, and each of them receives every
// message posted on it: measured in Chrome 160 and Firefox 162, a second page
// saw the PIN (suites `portReach`). Like sendMessage, a port is private only
// against content scripts and web pages, not among extension pages.
api.runtime.onConnect.addListener((port) => {
  if (port.sender?.id !== api.runtime.id || !String(port.sender?.url ?? "").startsWith(ownOrigin)) {
    port.disconnect();
    return;
  }
  openPorts.add(port);
  port.onMessage.addListener((m) => {
    if (m?.rpc === undefined) {
      port.postMessage({ echo: m, instance: INSTANCE });
      return;
    }
    handle(m.msg).then(
      (reply) => port.postMessage({ rpc: m.rpc, reply }),
      (e) => port.postMessage({ rpc: m.rpc, reply: { error: String(e?.stack ?? e) } }),
    );
  });
  port.onDisconnect.addListener(() => openPorts.delete(port));
});

// --- Realm hardening (round 3, M1/M6) ------------------------------------------
//
// Runs at the end of the first turn. In Firefox an extension page can reach
// this realm through runtime.getBackgroundPage() BEFORE that (critique round 3,
// MAJ-2: measured), so this only stops hooks installed later; a service worker
// has no window an extension page can reach. Freezes the intrinsics and locks
// every global binding, so that a page cannot replace `crypto.subtle.decrypt`,
// `Uint8Array`, `Promise.prototype.then`, … in here. Everything of ours lives
// in this closure, not on the global object.
const hardenReport = { frozen: 0, globalsLocked: 0, globalsRefused: [] };
function hardenRealm() {
  const seen = new Set();
  const freeze = (o) => {
    if (o === null || (typeof o !== "object" && typeof o !== "function") || seen.has(o)) return;
    seen.add(o);
    try {
      Object.freeze(o);
      hardenReport.frozen += 1;
    } catch {
      // some host objects refuse
    }
  };
  // MIN-2 (critique round 3): `browser`/`chrome` are skipped, so the extension
  // API namespace stays replaceable from a page (measured: storage.session.get
  // and idle.queryState hooks install). Not fixed: see MAJ-2 above.
  const skip = new Set(["browser", "chrome", "window", "self", "globalThis", "document", "location", "top", "parent", "frames"]);
  for (const name of Reflect.ownKeys(globalThis)) {
    const d = Reflect.getOwnPropertyDescriptor(globalThis, name);
    if (!d) continue;
    const v = "value" in d ? d.value : undefined;
    if (typeof v === "function") {
      freeze(v.prototype);
      freeze(v);
    } else if (v && typeof v === "object" && typeof name === "string" && /^[A-Z]/.test(name)) {
      freeze(v);
    }
    if (skip.has(name)) continue;
    const nd = d.configurable
      ? "value" in d
        ? { value: d.value, writable: false, configurable: false }
        : { configurable: false }
      : d.writable
        ? { writable: false }
        : null;
    if (!nd) continue;
    if (Reflect.defineProperty(globalThis, name, nd)) hardenReport.globalsLocked += 1;
    else hardenReport.globalsRefused.push(String(name));
  }
  freeze(Object.getPrototypeOf(Uint8Array.prototype));
  freeze(Object.getPrototypeOf(Uint8Array));
  freeze(Object.getPrototypeOf(async function () {}));
  freeze(Object.getPrototypeOf([][Symbol.iterator]()));
  freeze(Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]())));
  freeze(crypto.subtle);
  freeze(Object.getPrototypeOf(crypto.subtle));
  freeze(crypto);
  freeze(Object.getPrototypeOf(crypto));
  freeze(performance);
}
hardenRealm();
})();
