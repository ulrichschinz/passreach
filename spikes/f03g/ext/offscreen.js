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
// `chrome.extension.getViews()` and run code against its realm (it shares the
// realm's globals, prototypes and DOM). Round 3 (critique round 2, M1): the
// holder must not look anything up in that realm after it has started.
//   1. Every built-in and every method it uses is captured into a closure
//      constant on the first line, before any other code of the extension can
//      have run in this document; methods are called through captured
//      `Function.prototype.call` bindings ("uncurried"), never via `x.f()`.
//   2. No `instanceof` (it consults `Symbol.hasInstance` of a constructor the
//      attacker can reach): typed arrays are recognised by the internal-slot
//      getter of `%TypedArray%.prototype[Symbol.toStringTag]`, the message
//      source by the brand-checking `ServiceWorker.prototype.scriptURL` getter.
//   3. No spread, rest, `for…of`, array destructuring or `slice()` (Array
//      iterator, species); copies are `new U8(n)` + captured `%TypedArray%.set`.
//   4. The realm's intrinsics and the window's global properties are then
//      frozen / redefined non-writable and non-configurable.
// Round 4 (critique round 3, MAJ-2): this gives NO bar against script in an
// extension page. Such a page can close this document (or wait until there is
// none) and poll `chrome.extension.getViews()` while a new one is created, by
// itself or by the worker at the next unlock; it sees the new window before
// this file runs and replaces `Function.prototype.bind` or `Uint8Array`, which
// the first line then captures. Measured: hook installed and URK captured on
// the first attempt in both cases (attacks-chrome.mjs `startRace-*`). The
// hardening only stops hooks installed after the start, i.e. it costs such an
// attacker one lock. It stays in the spike as evidence; ADR 0310 revision 3
// does not require it for E-01.
//
// Round 3 (M2): the holder runs only in the real offscreen document: top-level
// (not an iframe, no opener) and without the APIs that every other extension
// page has (`chrome.storage`, `chrome.tabs`). Anything else gets no listener.
//
// Round 3 (M5): a 20 s tick compares the wall clock and the monotonic clock;
// a gap or a divergence (machine asleep, process frozen) wipes share B, so the
// next restore fails closed (locked; the PIN path stays).

// Classic script, loaded first in <head> and wrapped in a closure: it runs
// during parsing (a deferred module would leave a window in which another page
// could hook the realm first), and nothing it holds is a global.
(() => {
"use strict";
// --- 1. Capture, before anything else -----------------------------------------
const G = globalThis;
const FnCall = G.Function.prototype.call;
const FnBind = G.Function.prototype.bind;
const uncurry = (f) => FnBind.call(FnCall, f); // uncurry(f)(self, ...args) === self.f(...args)
const O = G.Object;
const R = G.Reflect;
const freezeO = O.freeze;
const isFrozen = O.isFrozen;
const getProto = O.getPrototypeOf;
const ownNames = R.ownKeys;
const defineProp = R.defineProperty;
const getOwnDesc = R.getOwnPropertyDescriptor;
const U8 = G.Uint8Array;
const TA = getProto(U8);
const TAproto = TA.prototype;
const taTag = uncurry(getOwnDesc(TAproto, G.Symbol.toStringTag).get); // brand check, no user code
const taLen = uncurry(getOwnDesc(TAproto, "length").get);
const taFill = uncurry(TAproto.fill);
const taSet = uncurry(TAproto.set);
const taBuffer = uncurry(getOwnDesc(TAproto, "buffer").get);
const ArrayCtor = G.Array;
const StringFn = G.String;
const dateNow = G.Date.now;
const perf = G.performance;
const perfNow = uncurry(getProto(perf).now);
const cryptoObj = G.crypto;
const getRandomValues = uncurry(getProto(cryptoObj).getRandomValues);
const randomUUID = uncurry(getProto(cryptoObj).randomUUID);
const subtle = cryptoObj.subtle;
const subtleImportKey = uncurry(getProto(subtle).importKey);
const subtleDeriveBits = uncurry(getProto(subtle).deriveBits);
const PromiseProto = G.Promise.prototype;
const pThen = uncurry(PromiseProto.then);
const setIntervalFn = G.setInterval;
const MessagePortProto = G.MessagePort.prototype;
const portPost = uncurry(MessagePortProto.postMessage);
const portClose = uncurry(MessagePortProto.close);
const EventTargetProto = G.EventTarget.prototype;
const addListener = uncurry(EventTargetProto.addEventListener);
const evStopImmediate = uncurry(G.Event.prototype.stopImmediatePropagation);
const MessageEventProto = G.MessageEvent.prototype;
const evData = uncurry(getOwnDesc(MessageEventProto, "data").get);
const evOrigin = uncurry(getOwnDesc(MessageEventProto, "origin").get);
const evSource = uncurry(getOwnDesc(MessageEventProto, "source").get);
const evPorts = uncurry(getOwnDesc(MessageEventProto, "ports").get);
const swScriptURL = uncurry(getOwnDesc(G.ServiceWorker.prototype, "scriptURL").get); // throws unless a ServiceWorker
const sw = G.navigator.serviceWorker;
const SwContainerProto = getProto(sw);
const swStartMessages = uncurry(SwContainerProto.startMessages);
const chromeObj = G.chrome;
const WORKER_URL = chromeObj.runtime.getURL("background.js");
const ORIGIN = G.location.origin;
const INSTANCE = randomUUID(cryptoObj);
const BOOT_AT = dateNow();
const MAX_PIN_FAILURES = 5;
const PIN_INFO = new G.TextEncoder().encode("passreach/v1/pin-unlock");
const TICK_MS = 20_000;
const GAP_MS = 3 * TICK_MS; // a tick later than this: asleep / frozen
const SKEW_MS = 10_000; // wall clock and monotonic clock diverged by more: asleep or clock jump

// M2: the real offscreen document is top-level, has no opener, and lacks the
// APIs every other extension page has. Read before anything can change them.
const IS_REAL_OFFSCREEN =
  G.top === G.window && G.opener === null && chromeObj.storage === undefined && chromeObj.tabs === undefined;

// --- Helpers that touch nothing global -------------------------------------------

const isU8 = (x) => x !== null && typeof x === "object" && taTag(x) === "Uint8Array";
const bytes = (x, n) => (isU8(x) && taLen(x) === n ? x : null);
const rand = (n) => getRandomValues(cryptoObj, new U8(n));
const copy = (x) => {
  const c = new U8(taLen(x));
  taSet(c, x);
  return c;
};
const wipe1 = (x) => {
  if (isU8(x)) taFill(x, 0);
};
function ctEqual(a, b) {
  if (!isU8(a) || !isU8(b) || taLen(a) !== taLen(b)) return false;
  const n = taLen(a);
  let d = 0;
  for (let i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d === 0;
}

let hold = null; // { b: Uint8Array(32), holdId: Uint8Array(16) }
let pepper = null; // { p: Uint8Array(32), id: Uint8Array(16), pending: number }
let clockOffsetMs = 0; // test only (fakeClock): shifts the wall clock
const wallNow = () => dateNow() + clockOffsetMs;
let lastTick = { wall: wallNow(), mono: perfNow(perf) };
let maxTickGapMs = 0;
let suspendEvent = null;

function wipeHold() {
  if (hold) {
    wipe1(hold.b);
    wipe1(hold.holdId);
  }
  hold = null;
}
function wipePepper() {
  if (pepper) {
    wipe1(pepper.p);
    wipe1(pepper.id);
  }
  pepper = null;
}

// --- 4. Freeze the realm and lock the global bindings ----------------------------

const hardenReport = { frozen: 0, globalsLocked: 0, globalsRefused: [] };
function harden() {
  const seen = new G.Set();
  const seenHas = uncurry(G.Set.prototype.has);
  const seenAdd = uncurry(G.Set.prototype.add);
  const freeze = (o) => {
    if (o === null || (typeof o !== "object" && typeof o !== "function") || seenHas(seen, o)) return;
    seenAdd(seen, o);
    try {
      freezeO(o);
      hardenReport.frozen += 1;
    } catch {
      // some host objects refuse
    }
  };
  const names = ownNames(G);
  const n = names.length;
  for (let i = 0; i < n; i++) {
    const name = names[i];
    const d = getOwnDesc(G, name);
    if (!d) continue;
    const v = "value" in d ? d.value : undefined;
    if (typeof v === "function") {
      freeze(v.prototype);
      freeze(v);
    } else if (v && typeof v === "object" && typeof name === "string" && name[0] >= "A" && name[0] <= "Z") {
      freeze(v); // JSON, Math, Reflect, Atomics, Intl, WebAssembly, CSS, ...
    }
    // Lock the binding itself: `w.Uint8Array = Proxy` must fail.
    if (d.configurable) {
      const nd = "value" in d ? { value: d.value, writable: false, configurable: false } : { configurable: false };
      if (defineProp(G, name, nd)) hardenReport.globalsLocked += 1;
      else hardenReport.globalsRefused[hardenReport.globalsRefused.length] = StringFn(name);
    } else if (d.writable) {
      if (defineProp(G, name, { writable: false })) hardenReport.globalsLocked += 1;
      else hardenReport.globalsRefused[hardenReport.globalsRefused.length] = StringFn(name);
    }
  }
  // Intrinsics without a global name, and the host objects the holder uses.
  freeze(TAproto);
  freeze(TA);
  freeze(getProto(async function () {}));
  freeze(getProto(function* () {}));
  freeze(getProto([][G.Symbol.iterator]()));
  freeze(getProto(getProto([][G.Symbol.iterator]())));
  freeze(getProto(new G.Map()[G.Symbol.iterator]()));
  freeze(getProto(""[G.Symbol.iterator]()));
  freeze(SwContainerProto);
  freeze(sw);
  freeze(G.navigator);
  freeze(subtle);
  freeze(getProto(subtle));
  freeze(cryptoObj);
  freeze(getProto(cryptoObj));
  freeze(perf);
  freeze(getProto(perf));
  // `chrome` is left alone: its bindings are installed lazily, and the holder
  // read everything it needs from it (WORKER_URL) on the first line.
}

// --- Holder operations -------------------------------------------------------------

async function pinDerive(id, ikm) {
  // K_pin = HKDF-SHA-512(ikm = KDF(PIN, salt), salt = pepper, info = "passreach/v1/pin-unlock").
  // The pepper never leaves this document. Each derivation counts as a failed
  // attempt until the worker confirms success (`pinOk`); after
  // MAX_PIN_FAILURES unconfirmed derivations the pepper is wiped.
  if (!pepper) return { error: "no pepper" };
  if (!ctEqual(pepper.id, id) || !bytes(ikm, 32)) return { error: "pepper id mismatch" };
  if (pepper.pending >= MAX_PIN_FAILURES) {
    wipePepper();
    return { error: "too many attempts" };
  }
  pepper.pending += 1;
  const key = await subtleImportKey(subtle, "raw", ikm, "HKDF", false, ArrayCtor.of("deriveBits"));
  wipe1(ikm);
  const k = new U8(
    await subtleDeriveBits(subtle, { name: "HKDF", hash: "SHA-512", salt: pepper.p, info: PIN_INFO }, key, 256),
  );
  return { reply: { k }, transfer: ArrayCtor.of(taBuffer(k)) };
}

function selfCheck() {
  return {
    promiseThen: isFrozen(PromiseProto),
    messagePort: isFrozen(MessagePortProto),
    eventTarget: isFrozen(EventTargetProto),
    swContainer: isFrozen(SwContainerProto),
    typedArray: isFrozen(TAproto) && isFrozen(U8.prototype),
    u8BindingLocked: getOwnDesc(G, "Uint8Array")?.configurable === false && getOwnDesc(G, "Uint8Array")?.writable === false,
    u8BindingIntact: G.Uint8Array === U8,
    frozenObjects: hardenReport.frozen,
    globalsLocked: hardenReport.globalsLocked,
    globalsRefused: hardenReport.globalsRefused,
  };
}

async function handle(msg) {
  const op = msg === null || typeof msg !== "object" ? undefined : msg.op;
  switch (op) {
    case "ping":
      return {
        reply: {
          instance: INSTANCE,
          bootAt: BOOT_AT,
          uptimeMs: dateNow() - BOOT_AT,
          hasHold: hold !== null,
          hasPepper: pepper !== null,
          pinPending: pepper === null ? null : pepper.pending,
          maxTickGapMs,
          suspendEvent,
          frozen: selfCheck(),
        },
      };
    case "putHold": {
      const b = bytes(msg.b, 32);
      const holdId = bytes(msg.holdId, 16);
      if (!b || !holdId) return { reply: { error: "bad hold" } };
      wipeHold();
      hold = { b, holdId };
      return { reply: { ok: true } };
    }
    case "getHold": {
      if (!hold) return { reply: { error: "empty" } };
      const b = copy(hold.b);
      const holdId = copy(hold.holdId);
      return { reply: { b, holdId }, transfer: ArrayCtor.of(taBuffer(b), taBuffer(holdId)) };
    }
    case "wipeHold":
      wipeHold();
      return { reply: { ok: true } };
    case "pepperNew":
      wipePepper();
      pepper = { p: rand(32), id: rand(16), pending: 0 };
      return { reply: { id: copy(pepper.id) } };
    case "pinDerive":
      return pinDerive(msg.id, msg.ikm);
    case "pinOk":
      if (pepper) pepper.pending = 0;
      return { reply: { ok: true } };
    case "wipePepper":
      wipePepper();
      return { reply: { ok: true } };
    case "tamper": // test only: fail-closed checks
      if (!hold) return { reply: { error: "empty" } };
      if (msg.what === "holdB") hold.b = rand(32);
      else if (msg.what === "holdId") hold.holdId = rand(16);
      return { reply: { ok: true } };
    case "fakeClock": // test only: pretend the machine slept for `ms`
      clockOffsetMs += typeof msg.ms === "number" ? msg.ms : 0;
      return { reply: { ok: true, offsetMs: clockOffsetMs } };
    default:
      return { reply: { error: "unknown op " + StringFn(op) } };
  }
}

// --- M5: suspend / clock-gap guard -------------------------------------------------

function tick() {
  const wall = wallNow();
  const mono = perfNow(perf);
  const dWall = wall - lastTick.wall;
  const dMono = mono - lastTick.mono;
  lastTick = { wall, mono };
  if (dWall > maxTickGapMs) maxTickGapMs = dWall;
  const skew = dWall - dMono;
  if (dWall > GAP_MS || dMono > GAP_MS || skew > SKEW_MS || skew < -SKEW_MS) {
    if (hold) suspendEvent = { at: wall, dWall, dMono, wiped: true };
    wipeHold(); // the next restore fails closed; the pepper (PIN path) stays
  }
}

// --- Message path --------------------------------------------------------------------

function fromOurWorker(e) {
  if (e.isTrusted !== true) return false; // own, unforgeable property
  if (evOrigin(e) !== ORIGIN) return false;
  const ports = evPorts(e);
  if (ports.length !== 1) return false;
  try {
    return swScriptURL(evSource(e)) === WORKER_URL;
  } catch {
    return false; // source is not a ServiceWorker
  }
}

function reply(port, out) {
  const r = out === null || typeof out !== "object" ? { error: "no reply" } : out;
  try {
    portPost(port, r.reply ?? { error: "no reply" }, r.transfer ?? ArrayCtor.of());
  } finally {
    portClose(port);
  }
}

if (IS_REAL_OFFSCREEN) {
  harden();
  addListener(
    sw,
    "message",
    (e) => {
      evStopImmediate(e);
      if (!fromOurWorker(e)) return;
      const port = evPorts(e)[0];
      tick(); // a message after a long gap is checked before it is served
      pThen(
        handle(evData(e)),
        (r) => reply(port, r),
        (err) => reply(port, { reply: { error: StringFn(err) } }),
      );
    },
    { capture: true },
  );
  swStartMessages(sw);
  setIntervalFn(tick, TICK_MS);
} else {
  // Not the real offscreen document (iframe, tab, popup window): hold nothing,
  // answer nothing. Still freeze, so the window is no stepping stone.
  harden();
}
})();
