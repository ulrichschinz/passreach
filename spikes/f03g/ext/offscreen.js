// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g offscreen document (Chrome only): holds share B of the URK and the PIN
// pepper in memory, nothing else.
//
// Channel: point to point with the extension's own service worker. The worker
// posts to this window client (`Client.postMessage`) with a MessagePort; the
// answer goes back on that port only. There is deliberately NO
// runtime.onMessage listener here: runtime messages are a broadcast that also
// reaches every extension page and arrive from content scripts too (critique
// round 1).
//
// Same-origin pages: any extension page can get this window from
// `chrome.extension.getViews()` and run code against its realm. The secrets
// live in module scope (not reachable from the window object); the realm's
// intrinsics are frozen before the listener is installed, so a page cannot
// hook Promise/MessagePort/EventTarget methods to observe them, and the message
// listener is the first capturing listener and stops all later ones. Events a
// page dispatches itself are rejected (`isTrusted`). This is defence in depth:
// script running in an extension page can ask the background for vault data
// anyway (see RESULTS.md §7).

// Classic script, loaded first in <head> and wrapped in a closure: it runs
// during parsing (a deferred module would leave a window in which another page
// could hook the realm first), and nothing it holds is a global.
(() => {
"use strict";
const WORKER_URL = chrome.runtime.getURL("background.js");
const ORIGIN = location.origin;
const INSTANCE = crypto.randomUUID();
const BOOT_AT = Date.now();
const MAX_PIN_FAILURES = 5;
const subtle = crypto.subtle;
const getRandomValues = crypto.getRandomValues.bind(crypto);
const enc = new TextEncoder();
const PIN_INFO = enc.encode("passreach/v1/pin-unlock");
const sw = navigator.serviceWorker;

let hold = null; // { b: Uint8Array(32), holdId: Uint8Array(16) }
let pepper = null; // { p: Uint8Array(32), id: Uint8Array(16), pending: number }

const rand = (n) => getRandomValues(new Uint8Array(n));
const wipe = (...xs) => xs.forEach((x) => x?.fill?.(0));
function ctEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
const bytes = (x, n) => (x instanceof Uint8Array && x.length === n ? x : null);

function harden() {
  const seen = new Set();
  const freeze = (o) => {
    if (o === null || (typeof o !== "object" && typeof o !== "function") || seen.has(o)) return;
    seen.add(o);
    try {
      Object.freeze(o);
    } catch {
      // some host objects refuse; they are listed by the self-check below
    }
  };
  for (const name of Object.getOwnPropertyNames(globalThis)) {
    if (name === "window" || name === "self" || name === "globalThis" || name === "document" || name === "location")
      continue;
    let v;
    try {
      v = globalThis[name];
    } catch {
      continue;
    }
    if (typeof v === "function") {
      freeze(v.prototype);
      freeze(v);
    } else if (v && typeof v === "object" && /^[A-Z]/.test(name)) {
      freeze(v); // JSON, Math, Reflect, Atomics, Intl, WebAssembly, CSS, ...
    }
  }
  // Intrinsics without a global name.
  freeze(Object.getPrototypeOf(Uint8Array.prototype)); // %TypedArray%.prototype
  freeze(Object.getPrototypeOf(Uint8Array)); // %TypedArray%
  freeze(Object.getPrototypeOf(async function () {}).constructor?.prototype);
  freeze(Object.getPrototypeOf([][Symbol.iterator]()));
  freeze(Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]())));
  freeze(Object.getPrototypeOf(sw));
  freeze(sw);
  freeze(subtle);
  freeze(Object.getPrototypeOf(subtle));
  freeze(Object.getPrototypeOf(crypto));
}

async function pinDerive(id, ikm) {
  // K_pin = HKDF-SHA-512(ikm = KDF(PIN, salt), salt = pepper, info = "passreach/v1/pin-unlock").
  // The pepper never leaves this document. Each derivation counts as a failed
  // attempt until the worker confirms success (`pinOk`); after
  // MAX_PIN_FAILURES unconfirmed derivations the pepper is wiped.
  if (!pepper) return { error: "no pepper" };
  if (!ctEqual(pepper.id, id) || !bytes(ikm, 32)) return { error: "pepper id mismatch" };
  if (pepper.pending >= MAX_PIN_FAILURES) {
    wipe(pepper.p);
    pepper = null;
    return { error: "too many attempts" };
  }
  pepper.pending += 1;
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const k = new Uint8Array(
    await subtle.deriveBits({ name: "HKDF", hash: "SHA-512", salt: pepper.p, info: PIN_INFO }, key, 256),
  );
  return { k, transfer: [k.buffer] };
}

async function handle(msg) {
  switch (msg?.op) {
    case "ping":
      return {
        instance: INSTANCE,
        bootAt: BOOT_AT,
        uptimeMs: Date.now() - BOOT_AT,
        hasHold: hold !== null,
        hasPepper: pepper !== null,
        pinPending: pepper?.pending ?? null,
        frozen: {
          promiseThen: Object.isFrozen(Promise.prototype),
          messagePort: Object.isFrozen(MessagePort.prototype),
          eventTarget: Object.isFrozen(EventTarget.prototype),
          swContainer: Object.isFrozen(Object.getPrototypeOf(sw)),
        },
        usedJSHeapSize: performance.memory?.usedJSHeapSize ?? null,
        totalJSHeapSize: performance.memory?.totalJSHeapSize ?? null,
      };
    case "putHold": {
      const b = bytes(msg.b, 32);
      const holdId = bytes(msg.holdId, 16);
      if (!b || !holdId) return { error: "bad hold" };
      if (hold) wipe(hold.b, hold.holdId);
      hold = { b, holdId };
      return { ok: true };
    }
    case "getHold": {
      if (!hold) return { error: "empty" };
      const b = hold.b.slice();
      const holdId = hold.holdId.slice();
      return { b, holdId, transfer: [b.buffer, holdId.buffer] };
    }
    case "wipeHold":
      if (hold) wipe(hold.b, hold.holdId);
      hold = null;
      return { ok: true };
    case "pepperNew":
      if (pepper) wipe(pepper.p);
      pepper = { p: rand(32), id: rand(16), pending: 0 };
      return { id: pepper.id.slice() };
    case "pinDerive":
      return pinDerive(msg.id, msg.ikm);
    case "pinOk":
      if (pepper) pepper.pending = 0;
      return { ok: true };
    case "wipePepper":
      if (pepper) wipe(pepper.p);
      pepper = null;
      return { ok: true };
    case "tamper": // test only: fail-closed checks
      if (!hold) return { error: "empty" };
      if (msg.what === "holdB") hold.b = rand(32);
      else if (msg.what === "holdId") hold.holdId = rand(16);
      return { ok: true };
    default:
      return { error: `unknown op ${msg?.op}` };
  }
}

function fromOurWorker(e) {
  const src = e.source;
  return (
    e.isTrusted === true &&
    e.origin === ORIGIN &&
    src instanceof ServiceWorker &&
    src.scriptURL === WORKER_URL &&
    e.ports.length === 1
  );
}

harden();
sw.addEventListener(
  "message",
  (e) => {
    e.stopImmediatePropagation();
    if (!fromOurWorker(e)) return;
    const port = e.ports[0];
    handle(e.data).then(
      (r) => {
        const { transfer = [], ...reply } = r ?? {};
        port.postMessage(reply, transfer);
        port.close();
      },
      (err) => {
        port.postMessage({ error: String(err) });
        port.close();
      },
    );
  },
  { capture: true },
);
sw.startMessages();
})();
