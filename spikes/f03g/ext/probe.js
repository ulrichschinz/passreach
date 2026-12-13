// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Extension page driven by the Playwright runner (it plays the popup). It
// reads storage directly (which does not wake the background) and sends
// messages to the background (which does).

const api = globalThis.browser ?? globalThis.chrome;
let port = null;
let rpcPort = null;
let rpcSeq = 0;
const rpcWait = new Map();

globalThis.f03g = {
  async send(msg) {
    const t0 = performance.now();
    const reply = await api.runtime.sendMessage(msg);
    return { reply, ms: performance.now() - t0 };
  },
  session: (keys = null) => api.storage.session.get(keys),
  sessionClear: () => api.storage.session.clear(),
  local: (keys = null) => api.storage.local.get(keys),
  async contexts() {
    if (!api.runtime.getContexts) return { supported: false };
    const all = await api.runtime.getContexts({});
    return { supported: true, types: all.map((c) => c.contextType) };
  },
  backgroundPageLoaded() {
    // Firefox only: returns the event page's window if it is loaded, without
    // starting it (extension.getBackgroundPage is synchronous).
    const f = api.extension?.getBackgroundPage;
    if (!f) return { supported: false };
    return { supported: true, loaded: f() !== null };
  },
  connect() {
    port = api.runtime.connect({ name: "probe" });
    globalThis.f03gPort = { connectedAt: Date.now(), disconnectedAt: null, replies: [] };
    port.onMessage.addListener((m) => globalThis.f03gPort.replies.push(m));
    port.onDisconnect.addListener(() => {
      globalThis.f03gPort.disconnectedAt = Date.now();
    });
    return true;
  },
  // Request/reply over a runtime.Port. Not private: every extension page with
  // a runtime.onConnect listener receives the messages too, the PIN included
  // (critique round 3, MIN-1; suites `portReach`).
  async rpc(msg) {
    if (!rpcPort) {
      rpcPort = api.runtime.connect({ name: "rpc" });
      rpcPort.onMessage.addListener((m) => {
        const w = rpcWait.get(m.rpc);
        if (w) {
          rpcWait.delete(m.rpc);
          w(m.reply);
        }
      });
      rpcPort.onDisconnect.addListener(() => {
        rpcPort = null;
        for (const w of rpcWait.values()) w({ error: "port disconnected" });
        rpcWait.clear();
      });
    }
    const id = ++rpcSeq;
    const t0 = performance.now();
    const reply = await new Promise((resolve) => {
      rpcWait.set(id, resolve);
      rpcPort.postMessage({ rpc: id, msg });
    });
    return { reply, ms: performance.now() - t0 };
  },
  rpcClose() {
    rpcPort?.disconnect();
    rpcPort = null;
    return true;
  },
  portPost(m) {
    port.postMessage(m);
    return true;
  },
  portState: () => globalThis.f03gPort ?? null,
  memory: () => ({
    usedJSHeapSize: performance.memory?.usedJSHeapSize ?? null,
  }),
};
document.documentElement.dataset.ready = "1";
