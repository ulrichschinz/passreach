// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike background (Chromium service worker, Firefox event page).
// TEST ONLY, not product code.
//
// Receives "mark-click" from content scripts, authenticates the message by
// the browser-supplied `sender` (never by payload fields), remembers which
// tab/frame/origin asked, and calls action.openPopup(). If that fails (or the
// measurement config forces the fallback), it sets a count on the toolbar
// badge and answers with a shortcut hint for the mark.
//
// Every step is logged to the measurement control server on 127.0.0.1:47990
// (the only host permission). The payload's `trusted` and `via` fields are
// logged for the measurement but never used for a decision.

"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const BROWSER = api.runtime.getURL("").startsWith("moz-extension:") ? "firefox" : "chromium";
const CONTROL = "http://127.0.0.1:47990";
const OPENER_TTL_MS = 10000;
const RATE_LIMIT_MS = 1000;

let config = {};
/** The last request to open the popup: {tabId, frameId, origin, url, via, at}. */
let opener = null;
const lastOpenByTab = new Map();

function log(ev, data = {}) {
  // Fire and forget: never await this before openPopup().
  fetch(`${CONTROL}/log`, {
    method: "POST",
    body: JSON.stringify({ ev, browser: BROWSER, t: Date.now(), ...data }),
  }).catch(() => {});
}

async function loadConfig() {
  try {
    const r = await fetch(`${CONTROL}/config`, { cache: "no-store" });
    config = await r.json();
  } catch (e) {
    config = {};
    log("config-error", { error: String(e) });
  }
  return config;
}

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
  if (sender.tab.active === false) return { ok: false, reason: "tab-not-active", who };
  return { ok: true, who };
}

function isPopupSender(sender) {
  return sender.id === api.runtime.id && !sender.tab && sender.url === api.runtime.getURL("popup.html");
}

async function fallback(who, reason) {
  // The real extension shows the number of vault matches for the frame
  // origin; the spike has no vault and shows 1.
  const tabId = who.tabId;
  await api.action.setBadgeText({ tabId, text: "1" });
  await api.action.setBadgeBackgroundColor({ tabId, color: "#8a6d1f" });
  const badge = await api.action.getBadgeText({ tabId });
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
  log("fallback", { reason, badge, shortcut, hint, who });
  return { hint, badge };
}

function openPopupNow(who, via, respond) {
  const t0 = Date.now();
  let p;
  try {
    p = config.forceFallback ? Promise.reject(new Error("forced fallback (config)")) : api.action.openPopup();
  } catch (e) {
    p = Promise.reject(e);
  }
  p.then(
    () => {
      log("openPopup-ok", { via, ms: Date.now() - t0, who });
      respond({ opened: true });
    },
    async (e) => {
      log("openPopup-error", { via, error: String(e?.message ?? e), ms: Date.now() - t0, who });
      try {
        respond({ opened: false, ...(await fallback(who, String(e?.message ?? e))) });
      } catch (e2) {
        log("fallback-error", { error: String(e2) });
        respond({ opened: false });
      }
    },
  );
}

function requestPopup(who, via, respond) {
  const now = Date.now();
  if (now - (lastOpenByTab.get(who.tabId) ?? 0) < RATE_LIMIT_MS) {
    log("rate-limited", { who, via });
    respond({ opened: false, rateLimited: true });
    return;
  }
  lastOpenByTab.set(who.tabId, now);
  opener = { ...who, via, at: now };
  const delay = config.bgDelay ?? 0;
  if (delay === "await") {
    // One round trip to the browser before the call.
    api.storage.session.get("x").then(() => openPopupNow(who, via, respond));
  } else if (typeof delay === "number" && delay > 0) {
    setTimeout(() => openPopupNow(who, via, respond), delay);
  } else {
    openPopupNow(who, via, respond);
  }
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const type = msg && typeof msg === "object" ? msg.type : null;

  if (type === "popup-hello") {
    if (!isPopupSender(sender)) {
      log("sender-rejected", { type, reason: "not-the-popup" });
      return false;
    }
    const fresh = opener && Date.now() - opener.at < OPENER_TTL_MS ? opener : null;
    opener = null;
    sendResponse({ opener: fresh, browser: BROWSER, autoCloseMs: config.popupAutoCloseMs ?? 800 });
    return false;
  }

  const check = checkContentSender(sender);

  if (type === "report") {
    log(`cs:${msg.what}`, { ...msg.data, frameId: sender.frameId, origin: check.who?.origin ?? null });
    return false;
  }

  if (type === "hello") {
    loadConfig().then((c) => {
      log("hello", { who: check.who ?? null, senderOk: check.ok, reason: check.reason ?? null });
      sendResponse({ config: c });
    });
    return true;
  }

  if (type === "mark-click") {
    log("mark-click", { who: check.who ?? null, claimTrusted: msg.trusted, claimVia: msg.via });
    if (!check.ok) {
      log("sender-rejected", { type, reason: check.reason, who: check.who ?? null });
      sendResponse({ opened: false, rejected: check.reason });
      return false;
    }
    requestPopup(check.who, String(msg.via), sendResponse);
    return true;
  }

  log("sender-rejected", { type, reason: "unknown-type" });
  return false;
});

api.commands.onCommand.addListener((name, tab) => {
  log("command", { name, tabId: tab?.id ?? null });
  if (name !== "open-popup") return;
  const who = { tabId: tab?.id ?? null, frameId: null, origin: null, url: null };
  opener = { ...who, via: "command", at: Date.now() };
  openPopupNow(who, "command", () => {});
});

const menus = api.menus ?? api.contextMenus;
api.runtime.onInstalled.addListener(() => {
  menus.create({ id: "f03h-open", title: "PassReach: choose item (F-03h)", contexts: ["editable"] });
});
menus.onClicked.addListener((info, tab) => {
  const who = {
    tabId: tab?.id ?? null,
    frameId: info.frameId ?? null,
    origin: info.frameUrl ? new URL(info.frameUrl).origin : info.pageUrl ? new URL(info.pageUrl).origin : null,
    url: info.frameUrl ?? info.pageUrl ?? null,
  };
  log("context-menu", { who });
  opener = { ...who, via: "context-menu", at: Date.now() };
  openPopupNow(who, "context-menu", () => {});
});

log("background-start", { version: api.runtime.getManifest().version, ua: navigator.userAgent });
loadConfig();
