// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Key holding, simplest safe variant of ADR 0310 (sprint cut of E-01):
// the URK stays in the WASM memory of the background and nowhere else.
//
// - While an account exists, an extension API call every 20 s keeps the
//   background alive (both browsers kill an idle background after 30 s;
//   an API call resets that timer, ADR 0310 "Context").
// - Every request from an extension page counts as activity. When no
//   request came for the idle timeout (Settings.lockTimeoutSecs, default
//   900 s) while unlocked, the vault is locked: the client drops the URK
//   and the decrypted replicas.
// - A browser restart, extension reload or crash ends the background and
//   with it the URK: the vault comes back locked (real client). Nothing
//   about the keys is ever written to storage.session or storage.local.

import type { LockState } from "../shared/core";
import type { WebExt } from "../shared/webext";
import { timer } from "../../../../design/dist/tokens";

const TICK_MS: number = timer.lockCheck;
const DEFAULT_TIMEOUT_S = 900;

export class KeyHold {
  readonly #api: WebExt;
  readonly #lock: (by: "idle" | "system") => Promise<void>;
  readonly #timeout: () => Promise<number>;
  #interval: ReturnType<typeof setInterval> | undefined;
  #state: LockState = "noAccount";
  #last = Date.now();
  #timeoutMs = DEFAULT_TIMEOUT_S * 1000;
  readonly #tickMs: number;

  /**
   * @param lock locks the vault (client lock plus whatever goes with it)
   * @param timeout the idle timeout in seconds, read at every unlock
   * @param tickMs keep-alive and idle check period (tests shorten it)
   */
  constructor(api: WebExt, lock: (by: "idle" | "system") => Promise<void>, timeout: () => Promise<number>, tickMs = TICK_MS) {
    this.#tickMs = tickMs;
    this.#api = api;
    this.#lock = lock;
    this.#timeout = timeout;
  }

  /** Activity: a request from one of the extension's pages. */
  touch(): void {
    this.#last = Date.now();
  }

  /**
   * Follows the lock state. The keep-alive runs whenever an account exists:
   * the sprint real client keeps its account only in memory, so a locked
   * background that died would forget the account (the locked client
   * holds no decrypted vault). The idle lock applies only while unlocked.
   */
  async follow(lock: LockState): Promise<void> {
    const was = this.#state;
    this.#state = lock;
    if (lock === "noAccount") {
      this.#stop();
      return;
    }
    if (this.#interval === undefined) {
      this.#interval = setInterval(() => {
        void this.#tick();
      }, this.#tickMs);
    }
    if (lock === "unlocked" && was !== "unlocked") {
      this.#last = Date.now();
      try {
        const secs = await this.#timeout();
        this.#timeoutMs = Number.isFinite(secs) && secs > 0 ? secs * 1000 : DEFAULT_TIMEOUT_S * 1000;
      } catch {
        this.#timeoutMs = DEFAULT_TIMEOUT_S * 1000;
      }
    }
  }

  /**
   * The operating system locked the screen (idle API "locked"): lock now,
   * as the idle timeout would. Only while unlocked; once.
   */
  async systemLocked(): Promise<boolean> {
    if (this.#state !== "unlocked") return false;
    this.#state = "locked";
    await this.#lock("system").catch(() => undefined);
    return true;
  }

  async #tick(): Promise<void> {
    if (this.#state === "unlocked" && Date.now() - this.#last >= this.#timeoutMs) {
      this.#state = "locked";
      await this.#lock("idle").catch(() => undefined);
      return;
    }
    // Keep-alive: resets the browser's idle timer for the background.
    await this.#api.runtime.getPlatformInfo().catch(() => undefined);
  }

  #stop(): void {
    if (this.#interval !== undefined) clearInterval(this.#interval);
    this.#interval = undefined;
  }
}
