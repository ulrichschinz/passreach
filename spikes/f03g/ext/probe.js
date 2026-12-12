// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Extension page driven by the Playwright runner (it plays the popup). It
// reads storage directly (which does not wake the background) and sends
// messages to the background (which does).

const api = globalThis.browser ?? globalThis.chrome;
let port = null;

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
