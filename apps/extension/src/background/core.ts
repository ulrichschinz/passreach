// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The client core in the background: pr-wasm built with the fake client
// (ADR 0576). The background is the only context that loads the WASM
// module (04 §6.1); pages reach the client only through messages.
//
// E-00 holds no keys and implements no key holding (ADR 0310 is E-01).
// The fake starts again when the background restarts; to model the cost of
// such a restart for the popup-open budget (07 §3), the demo scenario (a
// word, no secret) is kept in storage.session and the fake is recreated in
// it (ADR 0603).

import init, { WasmClient } from "../../../../target/wasm-pkg-fake/pr_wasm.js";
import wasmUrl from "../../../../target/wasm-pkg-fake/pr_wasm_bg.wasm?url";
import type { DemoScenario } from "../shared/protocol";
import type { WebExt } from "../shared/webext";

export { isPassReachError, parseOrigin } from "../../../../target/wasm-pkg-fake/pr_wasm.js";
export type { WasmClient };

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
    await init({ module_or_path: wasmUrl });
    const stored = await api.storage.session.get(DEMO_KEY);
    const demo = readDemo(stored[DEMO_KEY]);
    const core = new Core(api, WasmClient.fake(demo.scenario), demo);
    await core.ensureExtras();
    return core;
  }

  get client(): WasmClient {
    return this.#client;
  }

  /** Replaces the client by a fresh fake in `scenario` (demo switch). */
  async reset(scenario: DemoScenario, extraItems: number): Promise<void> {
    const old = this.#client;
    this.#client = WasmClient.fake(scenario);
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
