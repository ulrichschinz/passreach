// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Background entry: the Chromium service worker and the Firefox event page
// (one module, ADR 0600). Listeners are registered in the first turn, as
// both browsers require for a background that is started by an event; the
// WASM core loads behind them and every request waits for it.

import type { Status } from "../shared/core";
import { type Push } from "../shared/protocol";
import { requireWebext, type Port } from "../shared/webext";
import { Core } from "./core";
import { createHandlers, type Capture } from "./handlers";
import { KeyHold } from "./hold";
import { Outbox } from "./outbox";
import { indicate } from "./indicator";
import { createRouter, type Route } from "./router";
import { acceptsEventPort, classify, originOf } from "./senders";
import { fillByCommand } from "./fill";
import { FillRecords, type Held } from "./saving";
import { syncCapture } from "./capture";
import { ClipboardClearer } from "./clipboard";
import { isAction, registerMenus, registerOmnibox, runAction } from "./menus";
import { localizerFor } from "../i18n";
import { Ceremonies, syncPasskeyScripts } from "../passkeys/ceremony";
import { timer } from "../../../../design/dist/tokens";

const api = requireWebext();
const ownOrigin = originOf(api.runtime.getURL(""));
if (ownOrigin === undefined) throw new Error("the extension has no origin");
const self = { id: api.runtime.id, origin: ownOrigin };
const ports = new Set<Port>();

function push(message: Push): void {
  for (const port of ports) {
    try {
      port.postMessage(message);
    } catch {
      ports.delete(port);
    }
  }
}

const capture: { value: Capture | undefined } = { value: undefined };
const pending = new Map<string, Held>();
const fills = new FillRecords(5 * 60 * 1000);
const carried = new Map<number, { origin: string; username: string; until: number }>();
const browserName = api.runtime.getURL("").startsWith("moz-extension:") ? "firefox" : "chromium";
const clipboard = new ClipboardClearer(api, browserName);

/** The toolbar button follows the lock state and a waiting save (09 §5). */
async function showState(core: Core): Promise<void> {
  const held = pending;
  const status = core.client.status();
  const waiting = status.lock === "unlocked" ? (await core.client.pendingSaveList().catch(() => [])).length > 0 : false;
  await indicate(api, status.lock, capture.value !== undefined || held.size > 0 || waiting);
}

/** Why the vault locked on its own; the lock screen says it (I-01). */
const lockedBy: { value: "idle" | "system" | "restart" | undefined } = { value: undefined };

const ready: Promise<{ route: Route; core: Core; hold: KeyHold; outbox: Outbox }> = Core.start(api).then((core) => {
  const hold = new KeyHold(
    api,
    async (by) => {
      lockedBy.value = by;
      // Idle timeout or system lock: lock, drop a captured login (07 §4.3), tell the pages.
      const status = await core.client.lock();
      await clipboard.clearNow().catch(() => undefined);
      capture.value = undefined;
      pending.clear();
      await core.noteLock(false);
      push({ kind: "status", status });
      void showState(core);
    },
    async () => (await core.client.settingsGet()).lockTimeoutSecs,
  );
  const handlers = createHandlers({
    core,
    api,
    changed: (status: Status) => {
      if (status.lock !== "locked") lockedBy.value = undefined;
      push({ kind: "status", status });
      void hold.follow(status.lock);
      void showState(core);
    },
    demoPage: { url: null },
    capture,
    lockedBy,
    saveChanged: () => {
      void showState(core);
    },
    browser: browserName,
    pending,
    fills,
    carried,
    clipboard,
    passkeys: new Ceremonies(api, () => core),
  });
  const outbox = new Outbox({
    client: () => core.client,
    done: () => {
      push({ kind: "status", status: core.client.status() });
    },
    retry: timer.syncRetry,
    retryMax: timer.syncRetryMax,
  });
  void showState(core);
  // A fresh background that finds an account comes up locked (the key lives only in memory).
  if (core.client.status().lock === "locked") lockedBy.value = "restart";
  void hold.follow(core.client.status().lock);
  // System lock (screen locked): lock the vault too, where the API exists.
  api.idle?.onStateChanged.addListener((state) => {
    if (state === "locked") void hold.systemLocked();
  });
  void resync();
  core.onNewClient = () => {
    void pump(core, hold);
    void live(core);
  };
  void pump(core, hold);
  void live(core);
  return { route: createRouter(handlers, self), core, hold, outbox };
});

/**
 * After anything that may have changed the vault: open pages show it, and
 * the change goes to the server without waiting for a sync command. The
 * client reports no change events yet, so this asks it.
 */
function sendChanges(): void {
  void ready.then(({ core, outbox }) => {
    if (core.client.status().pendingWrites === 0) return;
    push({ kind: "status", status: core.client.status() });
    outbox.kick();
  });
}
globalThis.addEventListener("online", () => void ready.then(({ outbox }) => { outbox.online(); }));

/** Komfort mode with the permission for all sites: capture.js on every page (E-06). */
async function resync(): Promise<void> {
  const mode = (await api.storage.local.get("mode"))["mode"];
  await syncCapture(api, typeof mode === "string" ? mode : undefined).catch(() => false);
  // E-09: the passkey bridge on every https page, with the permission for all sites.
  await syncPasskeyScripts(api).catch(() => false);
}
api.permissions?.onAdded?.addListener(() => void resync());
api.permissions?.onRemoved?.addListener(() => void resync());

/**
 * Live sync (S-07): follows the server's event stream while unlocked and
 * syncs on every change hint, so a change on another device shows up here
 * at once. Errors (offline, locked, session gone) back off from 1 s to 60 s;
 * ends when the client is replaced.
 */
async function live(core: Core): Promise<void> {
  const generation = core.generation;
  let delay: number = timer.syncRetry;
  while (generation === core.generation && core.client.liveSync()) {
    if (core.client.status().lock !== "unlocked") {
      await new Promise((r) => setTimeout(r, timer.syncLocked));
      continue;
    }
    try {
      const report = await core.client.watchOnce();
      delay = timer.syncRetry;
      if (generation !== core.generation) break;
      if (report !== undefined) {
        push({ kind: "status", status: core.client.status() });
        if (report.pulled > 0 || report.newConflicts > 0) push({ kind: "items" });
      }
    } catch {
      await new Promise((r) => setTimeout(r, delay));
      delay = Math.min(delay * 2, timer.syncRetryMax);
    }
  }
}

/** Forwards the events of the current client to the open pages until the client is replaced. */
async function pump(core: Core, hold: KeyHold): Promise<void> {
  const generation = core.generation;
  const events = core.client.events();
  for (;;) {
    const event = await events.next();
    if (event === undefined || generation !== core.generation) break;
    if (event.kind === "statusChanged") push({ kind: "status", status: event.status });
    else if (event.kind === "locked") {
      // 07 §4.3: captured values go with the lock.
      capture.value = undefined;
      pending.clear();
      push({ kind: "status", status: core.client.status() });
    }
    if (event.kind === "statusChanged" || event.kind === "locked") {
      void hold.follow(core.client.status().lock);
      void showState(core);
    }
    else if (event.kind === "itemsChanged") push({ kind: "items" });
  }
  events.free();
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  ready
    .then(async ({ route, hold }) => {
      const reply = await route(message, sender);
      // Only an accepted request from one of our pages counts as activity:
      // a web page's content script (refused, or a reported submission)
      // cannot keep the vault open.
      const who = classify(sender, self);
      if ((reply as { ok?: unknown }).ok === true && who.ok && who.sender.kind !== "content") hold.touch();
      sendChanges();
      return reply;
    })
    .then(sendResponse, () => {
      sendResponse({ ok: false, failure: { code: "internal" } });
    });
  // Keep the channel open for the asynchronous answer (both browsers).
  return true;
});

api.runtime.onConnect.addListener((port) => {
  // The event port is for the extension's own pages only.
  if (!acceptsEventPort(port.name, port.sender, self)) {
    port.disconnect();
    return;
  }
  ports.add(port);
  port.onDisconnect.addListener(() => {
    ports.delete(port);
  });
  void ready.then(({ core }) => {
    if (ports.has(port)) port.postMessage({ kind: "status", status: core.client.status() } satisfies Push);
  });
});

// Keyboard shortcut (E-05 sprint cut): fill the page's first Match into
// the top frame. The command grants activeTab, like the toolbar button.
// The other commands (fill username/password/code, generate) act on the
// focused field like the context menu (menus.ts).
api.commands?.onCommand.addListener((command) => {
  if (command === "fill-login") {
    void ready.then(({ core }) => fillByCommand(core, api, fills)).catch(() => undefined).then(sendChanges);
    return;
  }
  if (!isAction(command)) return;
  void ready.then(({ core }) => runAction(core, api, command, fills)).catch(() => undefined).then(sendChanges);
});

// Context menu in page fields and the address bar keyword (E-05, menus.ts).
// Registered in the first turn, as both browsers require.
const texts = localizerFor(globalThis.navigator.languages);
void registerMenus(api, texts);
api.contextMenus?.onClicked.addListener((info) => {
  const action = info.menuItemId;
  if (!isAction(action)) return;
  // Only the top frame is filled (fill.ts); a click in a frame does nothing there.
  if (info.frameId !== undefined && info.frameId !== 0) return;
  void ready.then(({ core }) => runAction(core, api, action, fills)).catch(() => undefined).then(sendChanges);
});
registerOmnibox(api, texts, () => ready.then(({ core }) => core));

// First run (07 §4.1): a new installation has no account yet, so the
// setup opens in a tab. The fake starts without an account for it.
api.runtime.onInstalled.addListener((details) => {
  if (details.reason !== "install") return;
  void ready
    .then(({ core }) => (core.demo ? core.reset("noAccount", 0) : undefined))
    .then(() => api.tabs.create({ url: api.runtime.getURL("setup.html") }));
});
