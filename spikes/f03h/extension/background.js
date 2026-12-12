// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike background (Chromium service worker, Firefox event page).
// TEST ONLY, not product code.
//
// Receives "mark-click" from content scripts, authenticates the message by
// the browser-supplied `sender` (never by payload fields), requires the
// sender's window to be focused, records an opener for exactly that tab
// (bound to the frame's documentId) and calls
// action.openPopup({windowId: sender.tab.windowId}). If that fails (or the
// measurement config forces the fallback) the opener is dropped, the reply
// carries only a shortcut hint, and the toolbar badge (extension UI) gets the
// match count afterwards.
//
// What a content script ever receives (ADR 0311, critique M4): its own
// behaviour flags on "hello", and {opened, hint} on "mark-click". Neither
// depends on the vault: no match counts, no lock state, and the reply is
// sent before the (simulated) vault is consulted for the badge.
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

const api = globalThis.browser ?? globalThis.chrome;
const BROWSER = api.runtime.getURL("").startsWith("moz-extension:") ? "firefox" : "chromium";
const RUN = globalThis.F03H_RUN;
const CONTROL = RUN.control;
const TOKEN = `t=${encodeURIComponent(RUN.token)}`;
const OPENER_TTL_MS = 10000;
const RATE_LIMIT_MS = 1000;
/** The only config keys a content script gets. */
const CS_KEYS = ["guard", "topLayer", "csDelayMs", "trigger"];

// User-origin CSS (beats every author rule, !important included): the
// mark's ::backdrop is never painted (critique C3: `*::backdrop {...}` on the
// page turned it into an opaque wall over the field).
const MARK_CSS = `[data-passreach-mark]::backdrop {
  display: none !important; background: transparent !important; opacity: 0 !important;
  backdrop-filter: none !important; filter: none !important; }`;

let config = {};
/** Pending popup requests, one per tab: tabId -> {tabId, windowId, frameId, documentId, origin, url, via, at}. */
const openers = new Map();
const lastOpenByTab = new Map();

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

setInterval(() => {
  const now = Date.now();
  for (const [tabId, o] of openers) if (now - o.at >= OPENER_TTL_MS) dropOpener(tabId, "timeout", o);
}, 1000);

// A navigation of the opener's frame (or of the top frame) ends its document.
api.webNavigation.onCommitted.addListener((d) => {
  const o = openers.get(d.tabId);
  if (o && (d.frameId === 0 || d.frameId === o.frameId)) dropOpener(d.tabId, "navigated", o);
});
api.tabs.onRemoved.addListener((tabId) => dropOpener(tabId, "tab-closed"));

/**
 * Hands the opener to the popup only if it belongs to the active tab of the
 * popup's own window, is fresh, and its frame still holds the same document.
 * One-shot: it is removed in every case.
 */
async function openerForPopup(windowId) {
  const [tab] = await api.tabs.query({ active: true, windowId });
  if (!tab) return { opener: null, why: "no-active-tab" };
  const o = openers.get(tab.id);
  if (!o) {
    const others = [...openers.values()].map((x) => x.tabId);
    return { opener: null, why: others.length ? "opener-for-other-tab" : "no-opener", activeTabId: tab.id, otherOpeners: others };
  }
  openers.delete(tab.id);
  if (Date.now() - o.at >= OPENER_TTL_MS) return { opener: null, why: "opener-stale" };
  if (o.windowId !== windowId) return { opener: null, why: "opener-other-window" };
  let frame = null;
  try {
    frame = await api.webNavigation.getFrame({ tabId: o.tabId, frameId: o.frameId });
  } catch (e) {
    return { opener: null, why: `frame-gone: ${e?.message ?? e}` };
  }
  if (!frame) return { opener: null, why: "frame-gone" };
  if (frame.documentId !== undefined && o.documentId && frame.documentId !== o.documentId) {
    return { opener: null, why: "document-changed" };
  }
  // Firefox's getFrame has no documentId: the onCommitted drop above covers
  // navigations; the origin must still match.
  let frameOrigin = null;
  try {
    frameOrigin = new URL(frame.url).origin;
  } catch {
    frameOrigin = null;
  }
  if (frameOrigin !== o.origin) return { opener: null, why: "origin-changed" };
  return { opener: o, why: "ok", documentCheck: frame.documentId !== undefined ? "documentId" : "onCommitted+origin" };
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

/** openPopup() failed or is not allowed: drop the opener, answer with the hint, then set the badge. */
async function fallback(who, reason, respond) {
  dropOpener(who.tabId, `open-failed: ${reason}`);
  const { hint, shortcut } = await hintText();
  // The reply goes out before the vault is consulted (no timing signal).
  respond({ opened: false, hint });
  let badge = null;
  try {
    badge = await setBadge(who.tabId);
  } catch (e) {
    log("badge-error", { error: String(e) });
  }
  log("fallback", { reason, badge, shortcut, hint, who, vault: config.vault ?? "matches" });
}

function openPopupNow(who, via, respond) {
  const t0 = Date.now();
  let p;
  try {
    p = config.forceFallback
      ? Promise.reject(new Error("forced fallback (config)"))
      : api.action.openPopup(typeof who.windowId === "number" ? { windowId: who.windowId } : undefined);
  } catch (e) {
    p = Promise.reject(e);
  }
  p.then(
    () => {
      log("openPopup-ok", { via, ms: Date.now() - t0, who });
      respond({ opened: true });
    },
    (e) => {
      const error = String(e?.message ?? e);
      log("openPopup-error", { via, error, ms: Date.now() - t0, who });
      fallback(who, error, respond).catch((e2) => {
        log("fallback-error", { error: String(e2) });
        respond({ opened: false });
      });
    },
  );
}

function requestPopup(who, via, respond) {
  const now = Date.now();
  if (now - (lastOpenByTab.get(who.tabId) ?? 0) < RATE_LIMIT_MS) {
    log("rate-limited", { who, via });
    respond({ opened: false, hint: null });
    return;
  }
  lastOpenByTab.set(who.tabId, now);
  // The sender's window must be the focused one (an active tab in a
  // background window passes the tab check above).
  api.windows.get(who.windowId).then(
    (win) => {
      log("window-check", { windowId: who.windowId, focused: win.focused, state: win.state });
      if (!win.focused && !config.skipFocusCheck) {
        fallback(who, "window-not-focused", respond);
        return;
      }
      openers.set(who.tabId, { ...who, via, at: Date.now() });
      const delay = config.bgDelay ?? 0;
      if (delay === "await") {
        // One more round trip to the browser before the call.
        api.storage.session.get("x").then(() => openPopupNow(who, via, respond));
      } else if (typeof delay === "number" && delay > 0) {
        setTimeout(() => openPopupNow(who, via, respond), delay);
      } else {
        openPopupNow(who, via, respond);
      }
    },
    (e) => fallback(who, `window-check: ${e?.message ?? e}`, respond),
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
    openerForPopup(Number(msg.windowId)).then(
      (r) => {
        log("popup-opener-check", { windowId: msg.windowId, why: r.why, documentCheck: r.documentCheck ?? null, activeTabId: r.activeTabId ?? null, otherOpeners: r.otherOpeners ?? null });
        sendResponse({
          opener: r.opener,
          openerCheck: r.why,
          browser: BROWSER,
          vault: vaultState(),
          popup: { autoCloseMs: config.popupAutoCloseMs ?? 800, inputDelayMs: config.popupInputDelayMs ?? 500 },
        });
      },
      (e) => sendResponse({ opener: null, openerCheck: `error: ${e}`, browser: BROWSER, vault: vaultState(), popup: {} }),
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
    log("mark-click", { who: check.who ?? null, claimTrusted: msg.trusted, claimVia: msg.via });
    if (!check.ok) {
      log("sender-rejected", { type, reason: check.reason, who: check.who ?? null });
      // Same shape as every other answer; nothing about why.
      sendResponse({ opened: false, hint: null });
      return false;
    }
    requestPopup(check.who, String(msg.via), sendResponse);
    return true;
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
  if (who.tabId != null) openers.set(who.tabId, { ...who, via: "context-menu", at: Date.now() });
  openPopupNow(who, "context-menu", () => {});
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
