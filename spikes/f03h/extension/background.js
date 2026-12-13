// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike background (Chromium service worker, Firefox event page).
// TEST ONLY, not product code.
//
// Receives "mark-click" from content scripts and answers at once with a
// constant acknowledgement (before and independent of openPopup(), so the
// reply time never carries the popup's load time; critique round 2, M1).
// It then authenticates the message by the browser-supplied `sender` (never
// by payload fields), requires the sender's window to be focused, and
// records two things before calling
// action.openPopup({windowId: sender.tab.windowId}):
//
//   - a per-WINDOW mark record ("a mark click asked for a popup in this
//     window"). Every popup that opens in that window while the record is
//     live is input-locked and pre-selects nothing, whether or not the frame
//     targeting below still validates (critique round 2, blocker);
//   - a per-TAB opener (frame targeting) bound to frameId and documentId.
//     The popup gets it only if it still validates; otherwise the popup is
//     locked AND untargeted ("page changed" / "other tab").
//
// If openPopup() fails (or the config forces the fallback) both are dropped,
// the content script gets a separate {type: "hint"} message (sent only on
// that path, which never consults the vault or loads the popup), and the
// toolbar badge (extension UI) gets the match count afterwards.
//
// What a content script ever receives: its own behaviour flags on "hello",
// the constant {ack: true} on "mark-click", and the constant hint text on
// the fallback path. None of it depends on the vault.
//
// The vault is simulated by config.vault: "matches" (2 items), "empty" or
// "locked".
//
// Every step is logged to the measurement control server (address and
// per-run token in run.js, written by build.mjs; the only host permission
// besides the T-03 test hosts). The payload's `trusted` and `via` fields are
// logged for the measurement but never used for a decision.

"use strict";

if (!globalThis.F03H_RUN && typeof importScripts === "function") importScripts("run.js");
if (!globalThis.F03H_crossOriginTarget && typeof importScripts === "function") importScripts("origin.js");

const api = globalThis.browser ?? globalThis.chrome;
const BROWSER = api.runtime.getURL("").startsWith("moz-extension:") ? "firefox" : "chromium";
const RUN = globalThis.F03H_RUN;
const CONTROL = RUN.control;
const TOKEN = `t=${encodeURIComponent(RUN.token)}`;
const OPENER_TTL_MS = 10000;
const RATE_LIMIT_MS = 1000;
/** The only config keys a content script gets. */
const CS_KEYS = ["guard", "topLayer", "csDelayMs", "trigger"];
/** The only reply a content script gets to "mark-click". */
const ACK = Object.freeze({ ack: true });

// User-origin CSS (beats every author rule, !important included): the
// mark host's pseudo-elements are never painted. ::backdrop (critique C3:
// `*::backdrop {...}` on the page turned it into an opaque wall over the
// field), ::before and ::after (critique round 3, m1: page CSS gave the
// host an opaque ::after box over the button).
const MARK_CSS = `[data-passreach-mark]::backdrop {
  display: none !important; background: transparent !important; opacity: 0 !important;
  backdrop-filter: none !important; filter: none !important; }
[data-passreach-mark]::before, [data-passreach-mark]::after {
  content: none !important; display: none !important; }`;

let config = {};
/** Frame targeting, one per tab: tabId -> {tabId, windowId, frameId, documentId, origin, url, via, at, reqId}. */
const openers = new Map();
/**
 * Mark records, one per window: windowId -> {reqId, tabId, at, settled, consumed}.
 * Set before openPopup() is called for a mark click; every popup that opens
 * in the window while it is live is locked. Removed when openPopup() failed,
 * when it settled and a popup consumed it, or after OPENER_TTL_MS.
 */
const markWindows = new Map();
/** Last focused login field per tab (keyboard path, minor 6): tabId -> {frameId, documentId, origin, at}. */
const focusByTab = new Map();
const lastOpenByTab = new Map();
let reqSeq = 0;
/** Mark requests since the config was loaded (test hook unfocusedFromRequest). */
let markRequests = 0;

function log(ev, data = {}) {
  // Fire and forget: never await this before openPopup().
  fetch(`${CONTROL}/log?${TOKEN}`, {
    method: "POST",
    body: JSON.stringify({ ev, browser: BROWSER, t: Date.now(), ...data }),
  }).catch(() => {});
}

async function loadConfig() {
  try {
    const r = await fetch(`${CONTROL}/config?${TOKEN}`, { cache: "no-store" });
    config = await r.json();
    markRequests = 0;
  } catch (e) {
    config = {};
    log("config-error", { error: String(e) });
  }
  return config;
}

const pick = (o, keys) => Object.fromEntries(keys.filter((k) => k in o).map((k) => [k, o[k]]));

// ------------------------------------------------------------ simulated vault

function vaultState() {
  const v = config.vault ?? "matches";
  if (v === "locked") return { locked: true, items: [] };
  if (v === "empty") return { locked: false, items: [] };
  return { locked: false, items: [{ name: "Example — Privat" }, { name: "Example — Arbeit" }] };
}

/** Toolbar badge: extension UI, the only place besides the popup with a vault-dependent cue. */
async function setBadge(tabId) {
  const v = vaultState();
  const text = v.locked ? "" : v.items.length ? String(v.items.length) : "";
  await api.action.setBadgeText({ tabId, text });
  await api.action.setBadgeBackgroundColor({ tabId, color: "#8a6d1f" });
  return api.action.getBadgeText({ tabId });
}

// ------------------------------------------------------------- sender check

/**
 * Structural sender check. Returns {ok, reason, who}. Only browser-supplied
 * fields are used: sender.id, sender.tab, sender.frameId, sender.origin
 * (fallback: origin of sender.url), sender.documentId.
 */
function checkContentSender(sender) {
  if (sender.id !== api.runtime.id) return { ok: false, reason: "foreign-extension" };
  if (!sender.tab || typeof sender.tab.id !== "number" || typeof sender.frameId !== "number") {
    return { ok: false, reason: "not-a-content-script" };
  }
  let origin = typeof sender.origin === "string" ? sender.origin : null;
  const originSource = origin ? "sender.origin" : "sender.url";
  if (!origin && sender.url) {
    try {
      origin = new URL(sender.url).origin;
    } catch {
      origin = null;
    }
  }
  const who = {
    tabId: sender.tab.id,
    windowId: sender.tab.windowId,
    tabActive: sender.tab.active,
    frameId: sender.frameId,
    origin,
    originSource,
    url: sender.url ?? null,
    documentId: sender.documentId ?? null,
    rawSenderOrigin: sender.origin ?? null,
  };
  if (!origin || origin === "null") return { ok: false, reason: "opaque-origin", who };
  if (!/^https?:$/.test(new URL(origin).protocol)) return { ok: false, reason: "not-http", who };
  // sender.tab.active is also true for the active tab of a background
  // window; the focused-window check follows in requestPopup().
  if (sender.tab.active !== true) return { ok: false, reason: "tab-not-active", who };
  return { ok: true, who };
}

function isPopupSender(sender) {
  return sender.id === api.runtime.id && !sender.tab && sender.url === api.runtime.getURL("popup.html");
}

// ------------------------------------------------------------------ opener

function dropOpener(tabId, why, o = openers.get(tabId)) {
  if (!o || openers.get(tabId) !== o) return;
  openers.delete(tabId);
  log("opener-dropped", { why, tabId, frameId: o.frameId, via: o.via });
}

function dropMarkWindow(windowId, why, rec = markWindows.get(windowId)) {
  if (!rec || markWindows.get(windowId) !== rec) return;
  markWindows.delete(windowId);
  log("mark-record-dropped", { why, windowId, reqId: rec.reqId, consumed: rec.consumed });
}

setInterval(() => {
  const now = Date.now();
  for (const [tabId, o] of openers) if (now - o.at >= OPENER_TTL_MS) dropOpener(tabId, "timeout", o);
  for (const [windowId, rec] of markWindows) if (now - rec.at >= OPENER_TTL_MS) dropMarkWindow(windowId, "timeout", rec);
}, 1000);

// A navigation of the opener's frame (or of the top frame) ends its document.
// (The per-window mark record is NOT dropped on navigation: a page that
// reloads itself right after the click must still get a locked popup.)
api.webNavigation.onCommitted.addListener((d) => {
  const o = openers.get(d.tabId);
  if (o && (d.frameId === 0 || d.frameId === o.frameId)) dropOpener(d.tabId, "navigated", o);
  const f = focusByTab.get(d.tabId);
  if (f && (d.frameId === 0 || d.frameId === f.frameId)) focusByTab.delete(d.tabId);
});
api.tabs.onRemoved.addListener((tabId) => {
  dropOpener(tabId, "tab-closed");
  focusByTab.delete(tabId);
});

/**
 * Checks that the frame recorded in `o` still holds the same document.
 * Returns {ok, why, documentCheck}.
 *
 * What decides (critique round 3, m3): the documentId. Both measured
 * browsers report it on `sender` and on webNavigation.getFrame(), and a
 * document's origin never changes, so an unchanged documentId also means the
 * origin recorded from `sender.origin` at message time is still the frame's
 * origin. That origin is the browser's own answer, also for about:srcdoc and
 * about:blank documents (the creator's origin); the background never derives
 * it from the frame URL or the parent chain (the earlier parent walk never
 * decided anything, critique round 3 m3).
 *
 * Without a recorded documentId (only the context menu: menus.onClicked has
 * none) the frame's URL origin must equal the recorded one, and an about:
 * frame fails closed (its URL says nothing about its origin).
 */
async function validateFrame(o) {
  let frame = null;
  try {
    frame = await api.webNavigation.getFrame({ tabId: o.tabId, frameId: o.frameId });
  } catch (e) {
    return { ok: false, why: `frame-gone: ${e?.message ?? e}` };
  }
  if (!frame) return { ok: false, why: "frame-gone" };
  const about = /^about:/.test(frame.url ?? "");
  const suffix = about ? `+${frame.url.split(/[?#]/)[0]}` : "";
  if (o.documentId) {
    if (frame.documentId === undefined) return { ok: false, why: "no-documentId-from-getFrame" };
    if (frame.documentId !== o.documentId) return { ok: false, why: "document-changed" };
    return { ok: true, why: "ok", documentCheck: `documentId${suffix}` };
  }
  if (about) return { ok: false, why: "about-frame-without-documentId" };
  let urlOrigin = null;
  try {
    urlOrigin = new URL(frame.url).origin;
  } catch {
    urlOrigin = null;
  }
  if (!urlOrigin || urlOrigin !== o.origin) return { ok: false, why: "origin-changed" };
  return { ok: true, why: "ok", documentCheck: "url-origin" };
}

// R-B6: crossOriginTarget() comes from extension/origin.js (a global of the
// same classic-script scope). Used for EVERY targeted popup: mark, keyboard
// path and context menu (critique round 3, M1: the mark path never set it).

/**
 * Answers the popup's "who opened me". Two independent questions:
 *  1. lock: was the popup (very likely) opened by a mark click in this
 *     window? Then it is input-locked and pre-selects nothing, ALWAYS.
 *  2. targeting: which frame should it serve? The mark's frame only if the
 *     opener still validates for the active tab of this window; a failed
 *     validation removes the targeting, never the lock.
 * Without a mark record: context-menu opener, else the frame with the
 * focused login field (keyboard path), else the active tab's top frame.
 */
async function popupContext(windowId) {
  const rec = markWindows.get(windowId);
  let lock = null;
  if (rec && Date.now() - rec.at < OPENER_TTL_MS) {
    rec.consumed++;
    lock = { reqId: rec.reqId, tabId: rec.tabId, ageMs: Date.now() - rec.at };
    if (rec.settled) dropMarkWindow(windowId, "consumed", rec);
  }
  const [tab] = await api.tabs.query({ active: true, windowId });
  if (!tab) return { lock, opener: null, mode: lock ? "locked-no-tab" : "no-active-tab", why: "no-active-tab" };
  let topOrigin = null;
  try {
    topOrigin = new URL(tab.url ?? "").origin;
  } catch {
    topOrigin = null;
  }
  // TEST HOOK (critique round 4, n3): config.topOriginOverride replaces the
  // top frame's origin, e.g. null for a tab whose URL the extension cannot
  // read (no host permission for the top page).
  if (Object.hasOwn(config, "topOriginOverride")) topOrigin = config.topOriginOverride;
  const base = { lock, activeTabId: tab.id, topOrigin };
  if (lock && lock.tabId !== tab.id) {
    // window.open() right after the click, or a tab switch: nothing for the
    // new tab as a result of that click.
    return { ...base, opener: null, mode: "other-tab", why: "active-tab-is-not-the-mark-tab" };
  }
  const o = openers.get(tab.id);
  if (o) openers.delete(tab.id);
  if (lock) {
    if (!o || o.reqId !== lock.reqId) return { ...base, opener: null, mode: "page-changed", why: o ? "opener-of-other-request" : "opener-dropped" };
    if (Date.now() - o.at >= OPENER_TTL_MS) return { ...base, opener: null, mode: "page-changed", why: "opener-stale" };
    if (o.windowId !== windowId) return { ...base, opener: null, mode: "page-changed", why: "opener-other-window" };
    const v = await validateFrame(o);
    if (!v.ok) return { ...base, opener: null, mode: "page-changed", why: v.why };
    return { ...base, opener: o, mode: "mark", why: "ok", documentCheck: v.documentCheck, crossOrigin: crossOriginTarget(o, topOrigin) };
  }
  if (o && o.via === "context-menu" && o.windowId === windowId && Date.now() - o.at < OPENER_TTL_MS) {
    const v = await validateFrame(o);
    if (v.ok) return { ...base, opener: o, mode: "context-menu", why: "ok", documentCheck: v.documentCheck, crossOrigin: crossOriginTarget(o, topOrigin) };
  }
  const others = [...openers.values()].map((x) => x.tabId);
  // Keyboard path (minor 6): the frame that holds the focused login field.
  const f = focusByTab.get(tab.id);
  if (f) {
    const v = await validateFrame({ ...f, tabId: tab.id });
    if (v.ok) {
      const opener = { via: "focus", tabId: tab.id, frameId: f.frameId, origin: f.origin, documentId: f.documentId, url: f.url };
      return { ...base, opener, mode: "focus", why: "ok", documentCheck: v.documentCheck, crossOrigin: crossOriginTarget(opener, topOrigin) };
    }
  }
  return { ...base, opener: null, mode: "toolbar", why: others.length ? "opener-for-other-tab" : "no-opener", otherOpeners: others };
}

// --------------------------------------------------------------- open popup

async function hintText() {
  const commands = await api.commands.getAll();
  const shortcut = commands.find((c) => c.name === "_execute_action")?.shortcut || "";
  const de = (api.i18n.getUILanguage() || "").startsWith("de");
  const hint = shortcut
    ? de
      ? `PassReach: ${shortcut} drücken`
      : `PassReach: press ${shortcut}`
    : de
      ? "PassReach: Symbol in der Leiste anklicken"
      : "PassReach: click the toolbar icon";
  return { hint, shortcut };
}

/**
 * openPopup() failed or is not allowed: drop the opener and the mark record
 * OF THIS REQUEST, send the hint to the frame (a separate message: the
 * mark-click reply was already sent), then set the badge. This path never
 * loads the popup and consults the vault only after the hint is out.
 *
 * `reqId` is null when the request failed before it recorded anything
 * (window not focused, window check failed): then nothing is dropped. A
 * failure never drops another request's records (critique round 3, m5: a
 * second click from an unfocused window dropped the pending popup's mark
 * record, and that popup opened unlocked).
 */
async function fallback(who, reason, reqId) {
  const o = openers.get(who.tabId);
  if (reqId != null && o?.reqId === reqId) dropOpener(who.tabId, `open-failed: ${reason}`, o);
  const rec = markWindows.get(who.windowId);
  if (reqId != null && rec?.reqId === reqId) dropMarkWindow(who.windowId, `open-failed: ${reason}`, rec);
  const { hint, shortcut } = await hintText();
  const opts = { frameId: who.frameId };
  if (BROWSER === "chromium" && who.documentId) opts.documentId = who.documentId;
  // The badge (vault-dependent) is set only after the hint has been
  // delivered, so its work cannot delay the hint (Firefox T2, fix round 2).
  await api.tabs.sendMessage(who.tabId, { type: "hint", hint }, opts).catch((e) => log("hint-send-error", { error: String(e?.message ?? e) }));
  let badge = null;
  try {
    badge = await setBadge(who.tabId);
  } catch (e) {
    log("badge-error", { error: String(e) });
  }
  log("fallback", { reason, badge, shortcut, hint, who, vault: config.vault ?? "matches" });
}

function openPopupNow(who, via, reqId) {
  const t0 = Date.now();
  let p;
  try {
    p = config.forceFallback
      ? Promise.reject(new Error("forced fallback (config)"))
      : api.action.openPopup(typeof who.windowId === "number" ? { windowId: who.windowId } : undefined);
  } catch (e) {
    p = Promise.reject(e);
  }
  // Never awaited by the message handler: the content script already has its
  // constant reply.
  p.then(
    () => {
      log("openPopup-ok", { via, ms: Date.now() - t0, who });
      const rec = markWindows.get(who.windowId);
      if (rec && rec.reqId === reqId) {
        rec.settled = true;
        if (rec.consumed > 0) dropMarkWindow(who.windowId, "consumed", rec);
      }
    },
    (e) => {
      const error = String(e?.message ?? e);
      log("openPopup-error", { via, error, ms: Date.now() - t0, who });
      if (via === "context-menu") {
        const o = openers.get(who.tabId);
        if (o?.reqId === reqId) dropOpener(who.tabId, `open-failed: ${error}`, o);
        return;
      }
      fallback(who, error, reqId).catch((e2) => log("fallback-error", { error: String(e2) }));
    },
  );
}

function requestPopup(who, via) {
  const now = Date.now();
  if (now - (lastOpenByTab.get(who.tabId) ?? 0) < RATE_LIMIT_MS) {
    log("rate-limited", { who, via });
    return;
  }
  lastOpenByTab.set(who.tabId, now);
  // The sender's window must be the focused one (an active tab in a
  // background window passes the tab check above). This check does not
  // bind the popup: the per-window mark record does (ADR 0311 R-B3).
  api.windows.get(who.windowId).then(
    (win) => {
      // TEST HOOK (critique round 3, m5): config.unfocusedFromRequest = n
      // treats the n-th and later mark requests (counted since the config
      // was loaded) as coming from an unfocused window.
      markRequests++;
      const simulated = Number.isInteger(config.unfocusedFromRequest) && markRequests >= config.unfocusedFromRequest;
      const focused = win.focused && !simulated;
      log("window-check", { windowId: who.windowId, focused, state: win.state, simulated });
      if (!focused && !config.skipFocusCheck) {
        fallback(who, "window-not-focused", null);
        return;
      }
      const reqId = ++reqSeq;
      openers.set(who.tabId, { ...who, via, at: Date.now(), reqId });
      markWindows.set(who.windowId, { reqId, tabId: who.tabId, at: Date.now(), settled: false, consumed: 0 });
      const delay = config.bgDelay ?? 0;
      if (delay === "await") {
        // One more round trip to the browser before the call.
        api.storage.session.get("x").then(() => openPopupNow(who, via, reqId));
      } else if (typeof delay === "number" && delay > 0) {
        setTimeout(() => openPopupNow(who, via, reqId), delay);
      } else {
        openPopupNow(who, via, reqId);
      }
    },
    (e) => fallback(who, `window-check: ${e?.message ?? e}`, null),
  );
}

// --------------------------------------------------------------- messages

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const type = msg && typeof msg === "object" ? msg.type : null;

  if (type === "popup-hello") {
    if (!isPopupSender(sender)) {
      log("sender-rejected", { type, reason: "not-the-popup" });
      return false;
    }
    popupContext(Number(msg.windowId)).then(
      (r) => {
        log("popup-opener-check", { windowId: msg.windowId, mode: r.mode, why: r.why, lock: r.lock, documentCheck: r.documentCheck ?? null, activeTabId: r.activeTabId ?? null, otherOpeners: r.otherOpeners ?? null, crossOrigin: Boolean(r.crossOrigin) });
        sendResponse({
          opener: r.opener,
          openerCheck: r.why,
          mode: r.mode,
          lock: Boolean(r.lock),
          topOrigin: r.topOrigin ?? null,
          crossOrigin: Boolean(r.crossOrigin),
          documentCheck: r.documentCheck ?? null,
          browser: BROWSER,
          vault: vaultState(),
          popup: {
            autoCloseMs: config.popupAutoCloseMs ?? 800,
            inputDelayMs: config.popupInputDelayMs ?? 500,
            saveCard: config.saveCard ?? null,
          },
        });
      },
      (e) => sendResponse({ opener: null, openerCheck: `error: ${e}`, mode: "error", lock: true, browser: BROWSER, vault: vaultState(), popup: {} }),
    );
    return true;
  }

  const check = checkContentSender(sender);

  if (type === "report") {
    log(`cs:${msg.what}`, { ...msg.data, frameId: sender.frameId, origin: check.who?.origin ?? null });
    return false;
  }

  if (type === "hello") {
    loadConfig().then((c) => {
      log("hello", { who: check.who ?? null, senderOk: check.ok, reason: check.reason ?? null });
      // Guarded marks only (raw marks show what the page alone can do);
      // config.noUserCss switches it off to exercise the click-time check.
      if (check.who && typeof sender.tab?.id === "number" && c.guard && !c.noUserCss) {
        api.scripting
          .insertCSS({ target: { tabId: sender.tab.id, frameIds: [sender.frameId] }, css: MARK_CSS, origin: "USER" })
          .then(
            () => log("insertCSS-ok", { frameId: sender.frameId }),
            (e) => log("insertCSS-error", { frameId: sender.frameId, error: String(e?.message ?? e) }),
          );
      }
      sendResponse({ config: pick(c, CS_KEYS) });
    });
    return true;
  }

  if (type === "mark-click") {
    // Constant reply, sent before anything else happens (critique round 2,
    // M1): its timing and content never depend on the sender check, the
    // rate limit, openPopup(), the popup or the vault.
    sendResponse(ACK);
    log("mark-click", { who: check.who ?? null, claimTrusted: msg.trusted, claimVia: msg.via });
    if (!check.ok) {
      log("sender-rejected", { type, reason: check.reason, who: check.who ?? null });
      return false;
    }
    requestPopup(check.who, String(msg.via));
    return false;
  }

  if (type === "login-focus") {
    // Keyboard path (minor 6): which frame holds the focused login field.
    if (!check.ok && check.reason !== "tab-not-active") return false;
    const w = check.who;
    if (msg.focused) focusByTab.set(w.tabId, { frameId: w.frameId, documentId: w.documentId, origin: w.origin, url: w.url, at: Date.now() });
    else {
      const f = focusByTab.get(w.tabId);
      if (f && f.frameId === w.frameId && f.documentId === w.documentId) focusByTab.delete(w.tabId);
    }
    log("login-focus", { focused: Boolean(msg.focused), frameId: w.frameId, origin: w.origin });
    return false;
  }

  log("sender-rejected", { type, reason: "unknown-type" });
  return false;
});

// ----------------------------------------------- toolbar, shortcut, menu

api.commands.onCommand.addListener((name, tab) => {
  log("command", { name, tabId: tab?.id ?? null });
  if (name !== "open-popup") return;
  // Shortcut: no opener, the popup shows its window's active tab.
  if (tab?.id != null) dropOpener(tab.id, "shortcut");
  api.action.openPopup().then(
    () => log("openPopup-ok", { via: "command" }),
    (e) => log("openPopup-error", { via: "command", error: String(e?.message ?? e) }),
  );
});

const menus = api.menus ?? api.contextMenus;
api.runtime.onInstalled.addListener(() => {
  menus.create({ id: "f03h-open", title: "PassReach: choose item (F-03h)", contexts: ["editable"] });
});
menus.onClicked.addListener((info, tab) => {
  const who = {
    tabId: tab?.id ?? null,
    windowId: tab?.windowId ?? null,
    frameId: info.frameId ?? null,
    documentId: null,
    origin: info.frameUrl ? new URL(info.frameUrl).origin : info.pageUrl ? new URL(info.pageUrl).origin : null,
    url: info.frameUrl ?? info.pageUrl ?? null,
  };
  log("context-menu", { who });
  // Browser UI the page cannot trigger: frame targeting, but no mark record.
  const reqId = ++reqSeq;
  if (who.tabId != null) openers.set(who.tabId, { ...who, via: "context-menu", at: Date.now(), reqId });
  openPopupNow(who, "context-menu", reqId);
});

// Test commands from the harness (control server /cmd): "toolbar" opens
// the popup the way the toolbar button or the _execute_action shortcut does,
// i.e. without creating an opener.
async function pollCommands() {
  try {
    const r = await fetch(`${CONTROL}/cmd?${TOKEN}`, { cache: "no-store" });
    for (const c of await r.json()) {
      if (c.type === "toolbar") {
        log("test-command", { type: c.type });
        api.action.openPopup().then(
          () => log("openPopup-ok", { via: "toolbar(test)" }),
          (e) => log("openPopup-error", { via: "toolbar(test)", error: String(e?.message ?? e) }),
        );
      }
    }
  } catch {
    // control server not up
  }
}
setInterval(pollCommands, 250);

log("background-start", { version: api.runtime.getManifest().version, ua: navigator.userAgent });
loadConfig();
