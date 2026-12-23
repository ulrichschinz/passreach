// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Key holding, simplest safe variant of ADR 0310 (sprint cut of E-01):
// the URK stays in the WASM memory of the background and nowhere else.
//
// - While an account exists, an extension API call every 20 s keeps the
//   background alive (both browsers kill an idle background after 30 s;
//   an API call resets that timer, ADR 0310 "Context").
// - Activity is only what the user did (`touch`: a key, a click, an
//   unlock), never that a page asked for something by itself. Without it
//   for the idle timeout (Settings.lockTimeoutSecs) the vault is locked.
// - Guard of spec/protocol.md §11.4, at every tick and before every message
//   and command: more than 60 s since the last tick on either clock, or
//   the clocks more than 10 s apart, means the machine slept or the
//   background stood still, and the vault is locked too.
// - A lock counts only once it succeeded. Until then every tick tries it
//   again and nothing else is let through (ADR 0712).
// - A browser restart, extension reload or crash ends the background and
//   with it the URK: the vault comes back locked (real client). Nothing
//   about the keys is ever written to storage.session or storage.local.

import type { LockState } from "../shared/core";
import type { WebExt } from "../shared/webext";
import { HOLD_DRIFT_MS, HOLD_GAP_MS, HOLD_TICK_MS } from "../shared/limits";

const DEFAULT_TIMEOUT_S = 900;

/** Why the vault locks on its own. */
export type LockReason = "idle" | "system";

/** One moment on both clocks: the wall clock and the monotonic one. */
interface Moment {
  wall: number;
  mono: number;
}

const moment = (): Moment => ({ wall: Date.now(), mono: performance.now() });

export class KeyHold {
  readonly #api: WebExt;
  readonly #lock: (by: LockReason) => Promise<void>;
  readonly #timeout: () => Promise<number>;
  #interval: ReturnType<typeof setInterval> | undefined;
  #state: LockState = "noAccount";
  /** The user's last activity. */
  #last = moment();
  /** The last guard tick. */
  #ticked = moment();
  #timeoutMs = DEFAULT_TIMEOUT_S * 1000;
  /** A lock that is due and has not succeeded yet. */
  #due: LockReason | undefined;
  #locking: Promise<void> | undefined;
  readonly #tickMs: number;

  /**
   * @param lock locks the vault (client lock plus whatever goes with it); rejects while the vault is still open
   * @param timeout the idle timeout in seconds, read whenever the vault is reported unlocked
   * @param tickMs keep-alive and idle check period (tests shorten it)
   */
  constructor(api: WebExt, lock: (by: LockReason) => Promise<void>, timeout: () => Promise<number>, tickMs: number = HOLD_TICK_MS) {
    this.#tickMs = tickMs;
    this.#api = api;
    this.#lock = lock;
    this.#timeout = timeout;
  }

  /** The user did something. It never revives a session whose time is over. */
  touch(): void {
    if (this.#reason() === undefined) this.#last = moment();
  }

  /**
   * Follows the lock state. The keep-alive runs whenever an account exists:
   * the sprint real client keeps its account only in memory, so a locked
   * background that died would forget the account (the locked client
   * holds no decrypted vault). The idle lock applies only while unlocked;
   * its time is read again on every report, so a changed setting applies
   * at once.
   */
  async follow(lock: LockState): Promise<void> {
    const was = this.#state;
    this.#state = lock;
    if (lock !== "unlocked") this.#due = undefined;
    if (lock === "noAccount") {
      this.#stop();
      return;
    }
    if (this.#interval === undefined) {
      this.#ticked = moment();
      this.#interval = setInterval(() => {
        void this.#tick();
      }, this.#tickMs);
    }
    if (lock !== "unlocked") return;
    if (was !== "unlocked") {
      this.#last = moment();
      this.#ticked = moment();
    }
    try {
      const secs = await this.#timeout();
      if (Number.isFinite(secs) && secs > 0) this.#timeoutMs = secs * 1000;
    } catch {
      // The time read last stays (at first the default).
    }
  }

  /**
   * The operating system locked the screen (idle API "locked"): lock now,
   * as the idle timeout would. Only while unlocked; once.
   */
  async systemLocked(): Promise<boolean> {
    if (this.#state !== "unlocked") return false;
    this.#due ??= "system";
    return this.check();
  }

  /**
   * Before anything that uses the vault: locks if it is time to. Resolves
   * to whether the vault was locked by it; `overdue` then tells if even
   * that failed and nothing may be let through.
   */
  async check(): Promise<boolean> {
    const by = this.#reason();
    if (by === undefined) return false;
    this.#due = by;
    this.#locking ??= this.#lock(by)
      .then(
        () => {
          this.#due = undefined;
          this.#state = "locked";
        },
        () => undefined,
      )
      .finally(() => {
        this.#locking = undefined;
      });
    await this.#locking;
    return !this.overdue;
  }

  /**
   * The gate before every message, command and menu entry: locks if it is
   * time to, and lets nothing but "Lock" through while even that fails.
   */
  async admits(kind?: unknown): Promise<boolean> {
    await this.check();
    return !this.overdue || kind === "lock.lock";
  }

  /** A lock is due but has not succeeded. */
  get overdue(): boolean {
    return this.#due !== undefined;
  }

  #reason(): LockReason | undefined {
    if (this.#state !== "unlocked") return undefined;
    if (this.#due !== undefined) return this.#due;
    const now = moment();
    const wall = now.wall - this.#ticked.wall;
    const mono = now.mono - this.#ticked.mono;
    if (wall > HOLD_GAP_MS || mono > HOLD_GAP_MS || Math.abs(wall - mono) > HOLD_DRIFT_MS) return "idle";
    const idle = Math.max(now.wall - this.#last.wall, now.mono - this.#last.mono);
    return idle >= this.#timeoutMs ? "idle" : undefined;
  }

  async #tick(): Promise<void> {
    if (this.#reason() === undefined) this.#ticked = moment();
    else await this.check();
    // Keep-alive: resets the browser's idle timer for the background.
    await this.#api.runtime.getPlatformInfo().catch(() => undefined);
  }

  #stop(): void {
    if (this.#interval !== undefined) clearInterval(this.#interval);
    this.#interval = undefined;
  }
}
