// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g (BX-1) probe background: Chrome MV3 service worker and Firefox MV3
// event page, same file. It stands in for the background that will host the
// Rust/WASM core; `urk` below stands in for the URK held in WASM memory.
//
// Test-only shortcuts, never to be copied into E-01:
// - `unlock` and `status` return the fake URK (hex) so the runner can check
//   that a restore produced the same key;
// - the `wrap-idb` variant returns the raw bytes of its wrapping key so the
//   runner can search the profile directory for them.

const api = globalThis.browser ?? globalThis.chrome;
const HAS_OFFSCREEN = typeof api.offscreen !== "undefined";
const T_SCRIPT = performance.now();
const BOOT_AT = Date.now();
const INSTANCE = crypto.randomUUID();
const AAD = new TextEncoder().encode("passreach/f03g/session-slot");

let urk = null; // Uint8Array(32) while unlocked: the "WASM memory" copy
let memPart = null; // variants *-memory: the part that lives only in this context
globalThis.f03gCounter = 0; // a plain global, to show what a restart loses
const openPorts = new Set();

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (s) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const xor = (a, b) => a.map((v, i) => v ^ b[i]);

// --- IndexedDB (for the wrap-idb variant and the disk check) ----------------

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

// --- Offscreen document (Chrome only) ---------------------------------------

async function offscreenContexts() {
  if (!HAS_OFFSCREEN) return [];
  return api.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
}
async function ensureOffscreen(reason = "CLIPBOARD") {
  if ((await offscreenContexts()).length > 0) return false;
  await api.offscreen.createDocument({
    url: "offscreen.html",
    reasons: [reason],
    justification:
      "Clears the clipboard after a timeout and holds the second half of the vault key so that a service-worker restart does not lock the vault (PassReach F-03g spike).",
  });
  return true;
}
async function toOffscreen(msg) {
  if ((await offscreenContexts()).length === 0) return { error: "no-offscreen" };
  return api.runtime.sendMessage({ ...msg, target: "offscreen" });
}

// --- Key-holding variants ---------------------------------------------------
//
// Every variant keeps `urk` in this context's memory while it is alive. They
// differ in what survives a background restart:
//   plain-session    control: URK in storage.session as is (Bitwarden today)
//   split-offscreen  (a) Chrome: share A in storage.session, B in offscreen
//   split-memory     (a) Firefox: share A in storage.session, B here only
//   split-idb        (a') share A in storage.session, B (raw bytes) in IndexedDB
//   wrap-offscreen   (b) AES-GCM key (non-extractable) in offscreen, blob in session
//   wrap-idb         (b') AES-GCM key (non-extractable) in IndexedDB, blob in session
//   wrap-memory      (c) AES-GCM key (non-extractable) here only, blob in session

async function aesKey(raw, extractable = false) {
  return crypto.subtle.importKey("raw", raw, "AES-GCM", extractable, ["encrypt", "decrypt"]);
}
async function seal(key, plain) {
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: AAD }, key, plain));
  return { iv: hex(iv), ct: hex(ct) };
}
async function open(key, iv, ct) {
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: unhex(iv), additionalData: AAD }, key, unhex(ct)),
  );
}

async function unlock(variant) {
  await lock();
  const k = rand(32);
  const out = { variant };
  let slot;
  switch (variant) {
    case "plain-session":
      slot = { variant, urk: hex(k) };
      break;
    case "split-offscreen": {
      const a = rand(32);
      await ensureOffscreen();
      const r = await toOffscreen({ op: "putShare", share: hex(xor(k, a)) });
      if (!r?.ok) throw new Error(`offscreen putShare: ${JSON.stringify(r)}`);
      slot = { variant, a: hex(a) };
      out.shareA = hex(a);
      out.shareB = hex(xor(k, a));
      break;
    }
    case "split-memory": {
      const a = rand(32);
      memPart = xor(k, a);
      slot = { variant, a: hex(a) };
      out.shareA = hex(a);
      out.shareB = hex(memPart);
      break;
    }
    case "split-idb": {
      const a = rand(32);
      const b = xor(k, a);
      await idbPut("shareB", b);
      slot = { variant, a: hex(a) };
      out.shareA = hex(a);
      out.shareB = hex(b);
      break;
    }
    case "wrap-offscreen": {
      await ensureOffscreen();
      const r = await toOffscreen({ op: "wrap", urk: hex(k) });
      if (!r?.iv) throw new Error(`offscreen wrap: ${JSON.stringify(r)}`);
      slot = { variant, iv: r.iv, ct: r.ct };
      break;
    }
    case "wrap-idb": {
      // A fresh key per unlock. The raw bytes exist only so that the runner
      // can look for them on disk; E-01 would use generateKey(…, false).
      const raw = rand(32);
      const key = await aesKey(raw, false);
      await idbPut("wrapKey", key);
      slot = { variant, ...(await seal(key, k)) };
      out.wrapKeyHex = hex(raw);
      raw.fill(0);
      break;
    }
    case "wrap-memory": {
      memPart = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      slot = { variant, ...(await seal(memPart, k)) };
      break;
    }
    default:
      throw new Error(`unknown variant ${variant}`);
  }
  await api.storage.session.set({ slot });
  urk = k;
  out.urkHex = hex(k);
  out.slot = slot;
  return out;
}

async function lock() {
  urk = null;
  memPart = null;
  await api.storage.session.remove("slot");
  if ((await offscreenContexts()).length > 0) await toOffscreen({ op: "wipe" });
  await idbDel("wrapKey");
  await idbDel("shareB");
}

let restoreInfo = { state: "pending" };
async function restore() {
  const t0 = performance.now();
  const { slot } = await api.storage.session.get("slot");
  let k = null;
  let why = "no slot";
  if (slot) {
    try {
      switch (slot.variant) {
        case "plain-session":
          k = unhex(slot.urk);
          break;
        case "split-offscreen": {
          const r = await toOffscreen({ op: "getShare" });
          if (r?.share) k = xor(unhex(slot.a), unhex(r.share));
          else why = `share B unavailable: ${JSON.stringify(r)}`;
          break;
        }
        case "split-idb": {
          const b = await idbGet("shareB");
          if (b) k = xor(unhex(slot.a), b);
          else why = "no share B in IndexedDB";
          break;
        }
        case "split-memory":
        case "wrap-memory":
          why = "in-memory part lost with the previous background instance";
          break;
        case "wrap-offscreen": {
          const r = await toOffscreen({ op: "unwrap", iv: slot.iv, ct: slot.ct });
          if (r?.urk) k = unhex(r.urk);
          else why = `offscreen unwrap failed: ${JSON.stringify(r)}`;
          break;
        }
        case "wrap-idb": {
          const key = await idbGet("wrapKey");
          if (key) k = await open(key, slot.iv, slot.ct);
          else why = "no wrapping key in IndexedDB";
          break;
        }
      }
    } catch (e) {
      why = `error: ${e}`;
    }
  }
  urk = k;
  restoreInfo = {
    state: k ? "unlocked" : "locked",
    variant: slot?.variant ?? null,
    why: k ? null : why,
    restoreMs: performance.now() - t0,
    sinceScriptStartMs: performance.now() - T_SCRIPT,
  };
  // A slot that cannot be completed is useless; leave it for the runner to
  // inspect (E-01 must delete it and the other half instead).
}
const restored = restore();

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
  api.storage.session.set({ installed: { reason: d.reason, previousVersion: d.previousVersion ?? null, at: Date.now() } });
  api.storage.local.set({ installed: { reason: d.reason, previousVersion: d.previousVersion ?? null, at: Date.now() } });
});

api.alarms.onAlarm.addListener(async (alarm) => {
  const { alarm_log = [] } = await api.storage.session.get("alarm_log");
  alarm_log.push({ name: alarm.name, instance: INSTANCE, at: Date.now() });
  await api.storage.session.set({ alarm_log });
});

api.runtime.onConnect.addListener((port) => {
  openPorts.add(port);
  port.onMessage.addListener((m) => port.postMessage({ echo: m, instance: INSTANCE }));
  port.onDisconnect.addListener(() => openPorts.delete(port));
});

// A task that runs without extension API calls (timers only), or one that
// calls the storage API every `apiEveryMs`, to see what each does to the
// background lifetime. Start and end are written to storage.session.
function longTask(id, ms, apiEveryMs) {
  const t0 = Date.now();
  api.storage.session.set({ [`long_${id}`]: { started: t0, instance: INSTANCE, done: null } });
  let ticks = 0;
  const tick = async () => {
    if (Date.now() - t0 >= ms) {
      await api.storage.session.set({
        [`long_${id}`]: { started: t0, instance: INSTANCE, done: Date.now(), ticks },
      });
      return;
    }
    ticks += 1;
    if (apiEveryMs) await api.storage.session.get(`long_${id}`);
    setTimeout(tick, apiEveryMs || 1000);
  };
  setTimeout(tick, apiEveryMs || 1000);
}

async function quota() {
  const res = { QUOTA_BYTES: api.storage.session.QUOTA_BYTES ?? null, steps: [] };
  await api.storage.session.remove(Object.keys(await api.storage.session.get(null)).filter((k) => k.startsWith("q_")));
  const chunk = "x".repeat(1024 * 1024 - 64); // ~1 MiB of JSON per key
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

// --- Message router (extension pages only) ----------------------------------

const ownOrigin = api.runtime.getURL("");
async function handle(msg) {
  switch (msg.op) {
    case "ping":
      return { instance: INSTANCE, bootAt: BOOT_AT, uptimeMs: Date.now() - BOOT_AT, hasOffscreen: HAS_OFFSCREEN };
    case "unlock":
      return unlock(msg.variant);
    case "lock":
      await lock();
      return { ok: true };
    case "status":
      await restored;
      return {
        instance: INSTANCE,
        bootAt: BOOT_AT,
        unlocked: urk !== null,
        urkHex: urk ? hex(urk) : null,
        restore: restoreInfo,
        counter: globalThis.f03gCounter,
        openPorts: openPorts.size,
      };
    case "bump":
      globalThis.f03gCounter += 1;
      return { counter: globalThis.f03gCounter, instance: INSTANCE };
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
      return { created: await ensureOffscreen(msg.reason) };
    case "offscreenClose":
      if ((await offscreenContexts()).length > 0) await api.offscreen.closeDocument();
      return { ok: true };
    case "offscreenPing":
      return toOffscreen({ op: "ping" });
    case "idbHasKey":
      return {
        hasKey: (await idbGet("wrapKey")) !== undefined || (await idbGet("shareB")) !== undefined,
      };
    case "reload":
      setTimeout(() => api.runtime.reload(), 50);
      return { ok: true };
    default:
      throw new Error(`unknown op ${msg.op}`);
  }
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.target === "offscreen") return false; // for the offscreen document
  // Only this extension's own pages (a content script's sender.url is the web
  // page's URL). The probe page runs in a tab, so sender.tab is not checked.
  if (sender.id !== api.runtime.id || !String(sender.url ?? "").startsWith(ownOrigin)) {
    sendResponse({ error: "sender not allowed" });
    return false;
  }
  handle(msg).then(sendResponse, (e) => sendResponse({ error: String(e?.stack ?? e) }));
  return true;
});
