// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Key holding, simplest safe variant of ADR 0310 (sprint cut of E-01):
// the URK stays in the WASM memory of the background and nowhere else.
//
// - While the vault is unlocked, an extension API call every 20 s keeps
//   the background alive (both browsers kill an idle background after
//   30 s; an API call resets that timer, ADR 0310 "Context").
// - Every request from an extension page counts as activity. When no
//   request came for the idle timeout (Settings.lockTimeoutSecs, default
//   900 s), the vault is locked and the keep-alive stops; the browser may
//   then end the background, which loses nothing.
// - A browser restart, extension reload or crash ends the background and
//   with it the URK: the vault comes back locked (real client). Nothing
//   about the keys is ever written to storage.session or storage.local.

import type { LockState } from "../shared/core";
import type { WebExt } from "../shared/webext";

const TICK_MS = 20_000;
const DEFAULT_TIMEOUT_S = 900;

export class KeyHold {
  readonly #api: WebExt;
  readonly #lock: () => Promise<void>;
  readonly #timeout: () => Promise<number>;
  #interval: ReturnType<typeof setInterval> | undefined;
  #starting = false;
  #last = Date.now();
  #timeoutMs = DEFAULT_TIMEOUT_S * 1000;

  /**
   * @param lock locks the vault (client lock plus whatever goes with it)
   * @param timeout the idle timeout in seconds, read at every unlock
   */
  constructor(api: WebExt, lock: () => Promise<void>, timeout: () => Promise<number>) {
    this.#api = api;
    this.#lock = lock;
    this.#timeout = timeout;
  }

  /** Activity: a request from one of the extension's pages. */
  touch(): void {
    this.#last = Date.now();
  }

  /** Follows the lock state: holds while unlocked, lets go otherwise. */
  async follow(lock: LockState): Promise<void> {
    if (lock !== "unlocked") {
      this.#stop();
      return;
    }
    if (this.#interval !== undefined || this.#starting) return;
    this.#starting = true;
    this.#last = Date.now();
    try {
      const secs = await this.#timeout();
      this.#timeoutMs = Number.isFinite(secs) && secs > 0 ? secs * 1000 : DEFAULT_TIMEOUT_S * 1000;
    } catch {
      this.#timeoutMs = DEFAULT_TIMEOUT_S * 1000;
    }
    // A lock while the timeout was read cancelled this hold (#stop).
    if (!this.#stillStarting()) return;
    this.#starting = false;
    this.#interval = setInterval(() => {
      void this.#tick();
    }, TICK_MS);
  }

  async #tick(): Promise<void> {
    if (Date.now() - this.#last >= this.#timeoutMs) {
      this.#stop();
      await this.#lock().catch(() => undefined);
      return;
    }
    // Keep-alive: resets the browser's idle timer for the background.
    await this.#api.runtime.getPlatformInfo().catch(() => undefined);
  }

  #stillStarting(): boolean {
    return this.#starting;
  }

  #stop(): void {
    this.#starting = false;
    if (this.#interval !== undefined) clearInterval(this.#interval);
    this.#interval = undefined;
  }
}
