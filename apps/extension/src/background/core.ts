// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The client core in the background (E-01, sprint cut). The background is
// the only context that loads the WASM module (04 §6.1); pages reach the
// client only through messages.
//
// Key holding (simplest safe variant of ADR 0310): the URK lives only in
// the WASM memory of this background, nowhere else. A background restart
// (idle kill, browser restart, extension reload) therefore locks the vault;
// background/hold.ts keeps the background alive while unlocked and locks
// it after the idle timeout. No split shares, no PIN slot.
//
// Which client runs is decided in src/wasm.ts (CLIENT_KIND). The fake keeps
// its demo scenario (a word, no secret) in storage.session so a restarted
// background comes back the same way (ADR 0603); the real client does not.

import { CLIENT_KIND, initWasm, WasmClient, wasmUrl } from "../wasm";
import type { DemoScenario } from "../shared/protocol";
import type { WebExt } from "../shared/webext";
import { passwordKdf } from "./kdf";

export { classifyField, isPassReachError, parseOrigin, registrableDomain } from "../wasm";
export type { WasmClient };

/** storage.local key of the server address the user entered (no secret). */
export const SERVER_KEY = "serverUrl";

/** IndexedDB database of the persistent real client (H-1b). */
export const CLIENT_DB = "passreach-client";
/** storage.local key prefix of the client's secure slots (docs/08 §10: ASK, no platform protection). */
const SLOT_PREFIX = "slot:";

function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function fromHex(s: string): Uint8Array | null {
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** The secure-slot callbacks pr-wasm's `realPersistent` calls. */
function slots(api: WebExt): unknown {
  return {
    async get(name: string): Promise<Uint8Array | null> {
      const key = SLOT_PREFIX + name;
      const v = (await api.storage.local.get(key))[key];
      if (v === undefined) return null;
      // Fail closed on a damaged slot: the client refuses instead of guessing.
      const b = typeof v === "string" ? fromHex(v) : null;
      if (b === null) throw new Error("damaged secure slot");
      return b;
    },
    async put(name: string, bytes: Uint8Array): Promise<void> {
      await api.storage.local.set({ [SLOT_PREFIX + name]: toHex(bytes) });
      bytes.fill(0);
    },
    async delete(name: string): Promise<void> {
      await api.storage.local.remove(SLOT_PREFIX + name);
    },
    // Argon2id in a fresh, discarded KDF instance (ADR 0304/0544).
    kdf: passwordKdf,
  };
}

/**
 * The real client's constructor. Prefers the persistent one (account kept
 * locked across a browser restart, H-1b); looked up at run time so this
 * file compiles against the fake bindings. A stored account that cannot be
 * loaded rejects (fail closed) instead of silently starting without account.
 */
async function newRealClient(api: WebExt, serverUrl: string | undefined): Promise<WasmClient> {
  const ctor = WasmClient as unknown as Record<string, unknown>;
  const persistent = ctor["realPersistent"];
  if (typeof persistent === "function") {
    return await (persistent as (db: string, s: unknown) => Promise<WasmClient>).call(WasmClient, CLIENT_DB, slots(api));
  }
  const f = ctor["real"];
  if (typeof f === "function") return (f as (url: string | undefined) => WasmClient).call(WasmClient, serverUrl);
  throw new Error("the pr-wasm bindings have no real client constructor");
}

async function newClient(api: WebExt, scenario: DemoScenario, serverUrl: string | undefined): Promise<WasmClient> {
  return CLIENT_KIND === "real" ? await newRealClient(api, serverUrl) : WasmClient.fake(scenario);
}

interface DemoState {
  scenario: DemoScenario;
  /** Extra generated logins on top of the 200 sample items (07 §3 measures with 2 000). */
  extraItems: number;
}

const DEMO_KEY = "demo";
const DEFAULT_DEMO: DemoState = { scenario: "locked", extraItems: 0 };

function readDemo(raw: unknown): DemoState {
  if (typeof raw !== "object" || raw === null) return DEFAULT_DEMO;
  const r = raw as Record<string, unknown>;
  const scenario = r["scenario"] === "noAccount" || r["scenario"] === "unlocked" || r["scenario"] === "locked" ? r["scenario"] : "locked";
  const extra = typeof r["extraItems"] === "number" && Number.isInteger(r["extraItems"]) ? Math.min(Math.max(r["extraItems"], 0), 10000) : 0;
  return { scenario, extraItems: extra };
}

/** Holds the one client of this background and its demo state. */
export class Core {
  #client: WasmClient;
  #demo: DemoState;
  #extrasAdded = false;
  readonly #api: WebExt;
  /** Bumped on every new client, so event pumps of old clients stop. */
  generation = 0;
  /** Called after reset() made a new client. */
  onNewClient: () => void = () => undefined;

  private constructor(api: WebExt, client: WasmClient, demo: DemoState) {
    this.#api = api;
    this.#client = client;
    this.#demo = demo;
  }

  static async start(api: WebExt): Promise<Core> {
    await initWasm({ module_or_path: wasmUrl });
    const stored = await api.storage.session.get(DEMO_KEY);
    const demo = readDemo(stored[DEMO_KEY]);
    const core = new Core(api, await newClient(api, demo.scenario, await readServerUrl(api)), demo);
    await core.ensureExtras();
    return core;
  }

  /** True when the bindings hold the fake client (demo switches allowed). */
  get demo(): boolean {
    return CLIENT_KIND === "fake";
  }

  get client(): WasmClient {
    return this.#client;
  }

  /** Replaces the client by a fresh fake in `scenario` (demo switch). */
  async reset(scenario: DemoScenario, extraItems: number): Promise<void> {
    // Read before the swap: no await between taking the old client and
    // replacing it, so two resets at once never free the same client.
    const serverUrl = await readServerUrl(this.#api);
    const fresh = await newClient(this.#api, scenario, serverUrl);
    const old = this.#client;
    this.#client = fresh;
    this.generation += 1;
    old.free();
    this.onNewClient();
    this.#demo = { scenario, extraItems };
    this.#extrasAdded = false;
    await this.#save();
    await this.ensureExtras();
  }

  /** Remembers whether the vault is unlocked, so a restarted background comes back the same way (demo only). */
  async noteLock(unlocked: boolean): Promise<void> {
    const scenario: DemoScenario = unlocked ? "unlocked" : "locked";
    if (this.#demo.scenario === scenario || this.#demo.scenario === "noAccount") return;
    this.#demo = { ...this.#demo, scenario };
    await this.#save();
  }

  /** After account creation the demo is an account like the sample one. */
  async noteAccount(): Promise<void> {
    this.#demo = { ...this.#demo, scenario: "unlocked" };
    await this.#save();
  }

  /** Adds the generated logins once the vault is unlocked. */
  async ensureExtras(): Promise<void> {
    if (this.#extrasAdded || this.#demo.extraItems === 0 || this.#client.status().lock !== "unlocked") return;
    this.#extrasAdded = true;
    const client = this.#client;
    for (let i = 0; i < this.#demo.extraItems; i++) {
      const n = String(i + 1).padStart(4, "0");
      await client.vaultCreate({
        template: "login",
        name: `Demo ${n}`,
        fields: [],
        uris: [{ uri: `https://site${n}.demo.example/`, matchMode: "host" }],
        tags: ["demo"],
        notes: "",
        favorite: false,
        reprompt: false,
        sigilOverride: undefined,
      });
    }
  }

  async #save(): Promise<void> {
    await this.#api.storage.session.set({ [DEMO_KEY]: this.#demo });
  }
}

/** The server address the user entered in the settings, if any. */
export async function readServerUrl(api: WebExt): Promise<string | undefined> {
  const v = (await api.storage.local.get(SERVER_KEY))[SERVER_KEY];
  return typeof v === "string" && v !== "" ? v : undefined;
}

/**
 * Checks a server address the user typed: https (or http only for
 * localhost / 127.0.0.1, for the mock server), no credentials, no query.
 * Returns the origin form, or undefined.
 */
export function normaliseServerUrl(raw: string): string | undefined {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return undefined;
  }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return undefined;
  if (u.username !== "" || u.password !== "" || u.search !== "" || u.hash !== "") return undefined;
  const path = u.pathname.replace(/\/+$/, "");
  return `${u.origin}${path}`;
}
