// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Minimal client for Firefox's Remote Debugging Protocol (the protocol
// about:debugging and web-ext use). Packets are "<length>:<json>" over TCP.
// Used to install the probe as a temporary add-on (Playwright's Firefox does
// not pick up add-ons placed in the profile's extensions/ directory) and to
// terminate its background page on demand.

import { createConnection, createServer } from "node:net";

export async function freePort() {
  const srv = createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

export class Rdp {
  constructor(sock) {
    this.sock = sock;
    this.buf = Buffer.alloc(0);
    this.waiters = []; // { to, resolve, reject } in request order per actor
    this.greeting = null;
    sock.on("data", (d) => {
      this.buf = Buffer.concat([this.buf, d]);
      this.drain();
    });
  }
  static async connect(port, timeoutMs = 15000) {
    const t0 = Date.now();
    for (;;) {
      try {
        const sock = await new Promise((resolve, reject) => {
          const s = createConnection({ host: "127.0.0.1", port }, () => resolve(s));
          s.once("error", reject);
        });
        const rdp = new Rdp(sock);
        await new Promise((resolve) => {
          rdp.onGreeting = resolve;
        });
        return rdp;
      } catch (e) {
        if (Date.now() - t0 > timeoutMs) throw e;
        await new Promise((r) => setTimeout(r, 200));
      }
    }
  }
  drain() {
    for (;;) {
      const colon = this.buf.indexOf(":");
      if (colon < 0) return;
      const len = Number(this.buf.subarray(0, colon).toString());
      if (this.buf.length < colon + 1 + len) return;
      const msg = JSON.parse(this.buf.subarray(colon + 1, colon + 1 + len).toString());
      this.buf = this.buf.subarray(colon + 1 + len);
      if (!this.greeting && msg.from === "root" && msg.applicationType) {
        this.greeting = msg;
        this.onGreeting?.();
        continue;
      }
      const i = this.waiters.findIndex((w) => w.to === msg.from);
      if (i >= 0 && !msg.type) {
        const [w] = this.waiters.splice(i, 1);
        if (msg.error) w.reject(new Error(`${msg.error}: ${msg.message ?? ""}`));
        else w.resolve(msg);
      } else if (i >= 0 && msg.error) {
        const [w] = this.waiters.splice(i, 1);
        w.reject(new Error(`${msg.error}: ${msg.message ?? ""}`));
      }
      for (const l of this.listeners ?? []) l(msg);
    }
  }
  on(fn) {
    (this.listeners ??= []).push(fn);
  }
  request(to, type, params = {}) {
    const body = Buffer.from(JSON.stringify({ to, type, ...params }));
    return new Promise((resolve, reject) => {
      this.waiters.push({ to, resolve, reject });
      this.sock.write(`${body.length}:`);
      this.sock.write(body);
    });
  }
  async installTemporaryAddon(addonPath) {
    const root = await this.request("root", "getRoot");
    return (await this.request(root.addonsActor, "installTemporaryAddon", { addonPath, openDevTools: false })).addon;
  }
  async addonDescriptor(id) {
    const { addons } = await this.request("root", "listAddons");
    return addons.find((a) => a.id === id) ?? null;
  }
  // What about:debugging's "Terminate background script" button does.
  async terminateBackgroundScript(id) {
    const d = await this.addonDescriptor(id);
    if (!d) throw new Error(`add-on ${id} not found`);
    return this.request(d.actor, "terminateBackgroundScript");
  }
  close() {
    this.sock.destroy();
  }

  // --- Driving an ordinary tab (the probe page) ---------------------------

  async tabTarget(urlPrefix) {
    const { tabs } = await this.request("root", "listTabs");
    const d = tabs.find((t) => t.url.startsWith(urlPrefix));
    if (!d) return null;
    const { frame } = await this.request(d.actor, "getTarget");
    return { descriptor: d.actor, target: frame.actor, console: frame.consoleActor, url: d.url };
  }

  // Evaluates `expr` (which may return a promise) in the tab and returns the
  // JSON-decoded result. The console API returns grips, so the value is
  // JSON-encoded in the page and fetched as a (possibly long) string.
  async evaluate(consoleActor, expr, timeoutMs = 60000) {
    const slot = `__f03g_${Math.random().toString(36).slice(2)}`;
    await this.evalRaw(
      consoleActor,
      `globalThis.${slot} = { done: false }; Promise.resolve().then(() => (${expr})).then(` +
        `(v) => { globalThis.${slot} = { done: true, json: JSON.stringify(v ?? null) }; },` +
        `(e) => { globalThis.${slot} = { done: true, error: String(e && e.stack || e) }; }); 0`,
    );
    const t0 = Date.now();
    for (;;) {
      const state = await this.evalRaw(consoleActor, `JSON.stringify(globalThis.${slot})`);
      const st = JSON.parse(state);
      if (st.done) {
        await this.evalRaw(consoleActor, `delete globalThis.${slot}`);
        if (st.error) throw new Error(`${expr}: ${st.error}`);
        return JSON.parse(st.json);
      }
      if (Date.now() - t0 > timeoutMs) throw new Error(`evaluate timed out: ${expr}`);
      await new Promise((r) => setTimeout(r, 20));
    }
  }

  async evalRaw(consoleActor, text) {
    if (!this.evalResults) {
      this.evalResults = new Map();
      this.on((m) => {
        if (m.type === "evaluationResult") this.evalResults.set(m.resultID, m);
      });
    }
    const { resultID } = await this.request(consoleActor, "evaluateJSAsync", { text });
    const t0 = Date.now();
    while (!this.evalResults.has(resultID)) {
      if (Date.now() - t0 > 30000) throw new Error(`no evaluationResult for ${text}`);
      await new Promise((r) => setTimeout(r, 5));
    }
    const m = this.evalResults.get(resultID);
    this.evalResults.delete(resultID);
    if (m.exceptionMessage) throw new Error(`${text}: ${JSON.stringify(m.exceptionMessage)}`);
    const r = m.result;
    if (r && typeof r === "object" && r.type === "longString") {
      return (await this.request(r.actor, "substring", { start: 0, end: r.length })).substring;
    }
    if (r && typeof r === "object" && r.type === "undefined") return undefined;
    return r;
  }
}
