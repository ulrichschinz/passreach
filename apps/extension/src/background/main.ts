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
import { createHandlers } from "./handlers";
import { createRouter, type Route } from "./router";
import { classify, originOf } from "./senders";
import { fillByCommand } from "./fill";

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

const ready: Promise<{ route: Route; core: Core }> = Core.start(api).then((core) => {
  const handlers = createHandlers({
    core,
    api,
    changed: (status: Status) => {
      push({ kind: "status", status });
    },
    demoPage: { url: null },
  });
  core.onNewClient = () => {
    void pump(core);
  };
  void pump(core);
  return { route: createRouter(handlers, self), core };
});

/** Forwards the events of the current client to the open pages until the client is replaced. */
async function pump(core: Core): Promise<void> {
  const generation = core.generation;
  const events = core.client.events();
  for (;;) {
    const event = await events.next();
    if (event === undefined || generation !== core.generation) break;
    if (event.kind === "statusChanged") push({ kind: "status", status: event.status });
    else if (event.kind === "locked") push({ kind: "status", status: core.client.status() });
    else if (event.kind === "itemsChanged") push({ kind: "items" });
  }
  events.free();
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  ready
    .then(({ route }) => route(message, sender))
    .then(sendResponse, () => {
      sendResponse({ ok: false, failure: { code: "internal" } });
    });
  // Keep the channel open for the asynchronous answer (both browsers).
  return true;
});

api.runtime.onConnect.addListener((port) => {
  // The event port is for the extension's own pages only.
  const who = port.sender === undefined ? undefined : classify(port.sender, self);
  if (port.name !== "events" || who?.ok !== true || who.sender.kind === "content") {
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
api.commands?.onCommand.addListener((command) => {
  if (command !== "fill-login") return;
  void ready.then(({ core }) => fillByCommand(core, api)).catch(() => undefined);
});

// First run (07 §4.1): a new installation has no account yet, so the
// setup opens in a tab. In E-00 the fake starts without an account for it.
api.runtime.onInstalled.addListener((details) => {
  if (details.reason !== "install") return;
  void ready
    .then(({ core }) => core.reset("noAccount", 0))
    .then(() => api.tabs.create({ url: api.runtime.getURL("setup.html") }));
});
