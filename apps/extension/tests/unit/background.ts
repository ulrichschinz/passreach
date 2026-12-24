// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// The whole background (src/background/main.ts, on the fake client) inside
// a test, with a browser made of plain objects. The test plays the browser:
// it says which page a tab shows, who sends a message and which window
// closed. That reaches what no real browser does on request, such as a tab
// that is somewhere else by the time the next line runs.
//
// Needs target/wasm-pkg-fake (`just wasm-fake`, part of every build of the
// extension). main.ts keeps its state in the module: one background per
// `startBackground`, and the globals belong to the last one.

import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer, type ViteDevServer } from "vite";
import type { MessageSender, Port } from "../../src/shared/webext";

const EXT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const REPO = resolve(EXT, "../..");

export interface Answer {
  ok: boolean;
  value?: unknown;
  failure?: { code: string };
}

type Listener = (...args: never[]) => unknown;

/** `addListener` of one browser event, and the browser's side of it. */
function event() {
  const all: Listener[] = [];
  return { addListener: (cb: Listener) => void all.push(cb), fire: (...args: unknown[]) => all.map((cb) => (cb as (...a: unknown[]) => unknown)(...args)) };
}

export class Background {
  /** What the active tab shows; undefined is a page the extension may not read. */
  tab: { id: number; url: string } | undefined;
  /** Every command sent to a tab. */
  readonly commands: { tabId: number; message: Record<string, unknown> }[] = [];
  /** What the page's script answers. */
  answer: (message: Record<string, unknown>) => unknown = () => undefined;
  /** What the offscreen document was told (Chromium). */
  readonly offscreen: unknown[] = [];
  /** Copies made through the event page's own document (Firefox). */
  copies = 0;
  /** The dialog windows opened, by id. */
  readonly windows = new Map<number, string>();
  readonly #events = { message: event(), connect: event(), command: event(), idle: event(), windowClosed: event() };
  readonly #origin: string;
  #server: ViteDevServer | undefined;
  #client: { lock(): Promise<unknown> } | undefined;

  constructor(readonly browser: "chromium" | "firefox") {
    this.#origin = browser === "firefox" ? "moz-extension://5e3a1c2b-0d4f-4b6e-9a7c-2f1e8d3c4b5a" : "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
  }

  async start(): Promise<void> {
    const none = event();
    const area = () => {
      const data = new Map<string, unknown>();
      return {
        get: (k: string | string[]) => Promise.resolve(Object.fromEntries([k].flat().filter((x) => data.has(x)).map((x) => [x, data.get(x)]))),
        set: (o: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(o)) data.set(k, v);
          return Promise.resolve();
        },
        remove: (k: string | string[]) => {
          for (const x of [k].flat()) data.delete(x);
          return Promise.resolve();
        },
      };
    };
    const done = () => Promise.resolve();
    const api = {
      runtime: {
        id: "passreach@test",
        getURL: (path: string) => `${this.#origin}/${path}`,
        getPlatformInfo: () => Promise.resolve({}),
        sendMessage: (m: unknown) => {
          this.offscreen.push(m);
          return Promise.resolve(true);
        },
        onMessage: this.#events.message,
        onConnect: this.#events.connect,
        onInstalled: none,
      },
      tabs: {
        query: () => Promise.resolve(this.tab === undefined ? [] : [{ ...this.tab, active: true }]),
        create: done,
        sendMessage: (tabId: number, message: Record<string, unknown>) => {
          this.commands.push({ tabId, message });
          return Promise.resolve(this.answer(message));
        },
      },
      scripting: { executeScript: () => Promise.resolve([]) },
      storage: { local: area(), session: area() },
      action: { setIcon: done, setBadgeText: done, setBadgeBackgroundColor: done, setTitle: done },
      commands: { onCommand: this.#events.command, getAll: () => Promise.resolve([]) },
      idle: { onStateChanged: this.#events.idle },
      windows: {
        create: ({ url }: { url: string }) => {
          const id = 100 + this.windows.size;
          this.windows.set(id, url);
          return Promise.resolve({ id });
        },
        remove: done,
        onRemoved: this.#events.windowClosed,
      },
      ...(this.browser === "chromium" ? { offscreen: { createDocument: done, hasDocument: () => Promise.resolve(true) } } : {}),
    };
    const files = async (url: string | URL): Promise<Response> => {
      const path = new URL(String(url), "http://x").pathname.replace(/^\/@fs/, "");
      return new Response(await readFile(path), { headers: { "content-type": "application/wasm" } });
    };
    const document = {
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      execCommand: () => {
        this.copies += 1;
        return true;
      },
    };
    const g: Record<string, unknown> = { chrome: api, browser: undefined, fetch: files, addEventListener: () => undefined };
    if (this.browser === "firefox") g["document"] = document;
    for (const [k, value] of Object.entries(g)) Object.defineProperty(globalThis, k, { value, configurable: true, writable: true });
    this.#server = await createServer({ root: EXT, configFile: false, logLevel: "error", appType: "custom", cacheDir: resolve(REPO, "target/vite-unit"), optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, hmr: false, ws: false, watch: null, fs: { allow: [REPO] } } });
    // Keep hold of the client: it can lock on its own, without a request.
    const { WasmClient } = (await this.#server.ssrLoadModule("/src/wasm.ts")) as { WasmClient: { fake(scenario: string): { lock(): Promise<unknown> } } };
    const fake = WasmClient.fake.bind(WasmClient);
    WasmClient.fake = (scenario) => (this.#client = fake(scenario));
    await this.#server.ssrLoadModule("/src/background/main.ts");
  }

  async stop(): Promise<void> {
    await this.#server?.close();
  }

  /** A message from `sender`, as the browser would deliver it. */
  async send(sender: MessageSender, kind: string, params: unknown): Promise<Answer> {
    return new Promise((ok) => {
      this.#events.message.fire({ v: 1, kind, params }, sender, ok);
    });
  }

  /** A message from one of the extension's own pages. */
  async page(name: "vault" | "popup" | "passkey", kind: string, params: unknown = {}): Promise<Answer> {
    return this.send(this.own(name), kind, params);
  }

  /** What a page's own request must give. */
  async value<T>(name: "vault" | "popup" | "passkey", kind: string, params: unknown = {}): Promise<T> {
    const r = await this.page(name, kind, params);
    if (!r.ok) throw new Error(`${kind}: ${JSON.stringify(r.failure)}`);
    return r.value as T;
  }

  own(name: string): MessageSender {
    return { id: "passreach@test", url: `${this.#origin}/${name}.html`, frameId: 0 };
  }

  /** The content script of a web page. */
  content(url: string, tab: number, frameId = 0): MessageSender {
    return { id: "passreach@test", url, origin: new URL(url).origin, frameId, tab: { id: tab } };
  }

  /** Opens a port; whether the background kept it, and what it posted. */
  connect(name: string, sender: MessageSender): { closed: () => boolean; posted: unknown[] } {
    let closed = false;
    const posted: unknown[] = [];
    const port: Port = {
      name,
      sender,
      postMessage: (m) => void posted.push(m),
      disconnect: () => {
        closed = true;
      },
      onMessage: { addListener: () => undefined },
      onDisconnect: { addListener: () => undefined },
    };
    this.#events.connect.fire(port);
    return { closed: () => closed, posted };
  }

  /** The keyboard shortcut `command`. */
  press(command: string): void {
    this.#events.command.fire(command);
  }

  /** The operating system locks the screen. */
  screenLocked(): void {
    this.#events.idle.fire("locked");
  }

  /** The client locks on its own, not asked by the background. */
  async clientLocks(): Promise<void> {
    await this.#client?.lock();
  }

  /** The user closes a dialog window. */
  closeWindow(id: number): void {
    this.#events.windowClosed.fire(id);
  }

  async unlocked(): Promise<void> {
    await this.value("vault", "demo.reset", { scenario: "unlocked", extraItems: 0 });
  }

  /** A login in the vault; its id. */
  async login(name: string, uri: string, username: string, password: string): Promise<string> {
    const field = (kind: string, value: string) => ({ fieldId: undefined, kind, label: kind, section: undefined, sensitive: kind === "password", value: { kind: "set", value } });
    const draft = { template: "login", name, fields: [field("username", username), field("password", password)], uris: [{ uri, matchMode: "host" }], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined };
    return (await this.value<{ item: { summary: { id: string } } }>("vault", "vault.create", { draft })).item.summary.id;
  }
}
