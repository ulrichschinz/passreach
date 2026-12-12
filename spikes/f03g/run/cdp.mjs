// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Minimal Chrome DevTools Protocol client over the browser WebSocket.
//
// Why not Playwright for Chrome: Playwright auto-attaches to every service
// worker target, and a worker with an attached DevTools session is never
// stopped for idleness (measured: still running after 45 s). This client
// attaches only to the probe tab and observes the worker through the
// ServiceWorker domain and target discovery, which do not attach to it.

import { spawn } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { sleep } from "./lib.mjs";

export class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = [];
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`${msg.error.message} ${msg.error.data ?? ""}`));
        else resolve(msg.result);
      } else if (msg.method) {
        for (const l of this.listeners) l(msg);
      }
    });
  }
  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", reject, { once: true });
    });
    return new Cdp(ws);
  }
  send(method, params = {}, sessionId = undefined) {
    const id = this.nextId++;
    this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
  on(fn) {
    this.listeners.push(fn);
  }
  close() {
    this.ws.close();
  }
}

// Starts Chrome for Testing (Playwright's Chromium build) headless with the
// unpacked extension and returns { proc, cdp }.
export async function launchChrome({ executable, profile, extDir, extraArgs = [] }) {
  const args = [
    "--headless=new",
    `--user-data-dir=${profile}`,
    "--remote-debugging-port=0",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--password-store=basic",
    "--use-mock-keychain",
    ...(extDir ? [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] : []),
    ...extraArgs,
    "about:blank",
  ];
  rmSync(join(profile, "DevToolsActivePort"), { force: true });
  const proc = spawn(executable, args, { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => {
    stderr += d;
  });
  const portFile = join(profile, "DevToolsActivePort");
  for (let i = 0; i < 200 && !existsSync(portFile); i++) await sleep(50);
  if (!existsSync(portFile)) {
    proc.kill("SIGKILL");
    throw new Error(`Chrome did not start: ${stderr.slice(-2000)}`);
  }
  let lines = [];
  for (let i = 0; i < 50; i++) {
    lines = readFileSync(portFile, "utf8").trim().split("\n");
    if (lines.length >= 2) break;
    await sleep(50);
  }
  const cdp = await Cdp.connect(`ws://127.0.0.1:${lines[0]}${lines[1]}`);
  return { proc, cdp };
}

// Closes the browser and waits for the process to exit.
export async function closeChrome({ proc, cdp }) {
  if (proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((r) => proc.once("exit", r));
  try {
    await Promise.race([cdp.send("Browser.close"), sleep(3000)]);
  } catch {
    // The socket may close before the reply.
  }
  cdp.close();
  const t = setTimeout(() => proc.kill("SIGKILL"), 10000);
  await exited;
  clearTimeout(t);
}

// A tab attached with a flat session; evaluate() runs an expression in it.
export class Tab {
  constructor(cdp, targetId, sessionId) {
    Object.assign(this, { cdp, targetId, sessionId });
  }
  static async open(cdp, url) {
    const { targetId } = await cdp.send("Target.createTarget", { url });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    const tab = new Tab(cdp, targetId, sessionId);
    await tab.send("Runtime.enable");
    return tab;
  }
  send(method, params = {}) {
    return this.cdp.send(method, params, this.sessionId);
  }
  async evaluate(expression, timeoutMs = 60000) {
    const r = await Promise.race([
      this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }),
      sleep(timeoutMs).then(() => {
        throw new Error(`evaluate timed out: ${expression}`);
      }),
    ]);
    if (r.exceptionDetails) throw new Error(`${expression}: ${JSON.stringify(r.exceptionDetails).slice(0, 800)}`);
    return r.result.value;
  }
  async waitFor(expression, timeoutMs = 10000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      try {
        const v = await this.evaluate(expression, 2000);
        if (v) return v;
      } catch {
        // page not ready yet
      }
      await sleep(100);
    }
    throw new Error(`waitFor timed out: ${expression}`);
  }
  async navigate(url) {
    await this.send("Page.enable");
    await this.send("Page.navigate", { url });
  }
  close() {
    return this.cdp.send("Target.closeTarget", { targetId: this.targetId });
  }
}

// ID of an unpacked extension: SHA-256 of its absolute path, first 32 hex
// digits mapped 0-f -> a-p. Chrome uses the real path (macOS /var -> /private/var).
export async function unpackedExtensionId(extDir) {
  const { createHash } = await import("node:crypto");
  const { realpathSync } = await import("node:fs");
  const h = createHash("sha256").update(realpathSync(extDir)).digest("hex").slice(0, 32);
  return [...h].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
}
