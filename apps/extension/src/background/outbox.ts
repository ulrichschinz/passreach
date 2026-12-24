// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Sends local changes to the server on its own (ADR 0700). Until a change
// is sent it exists only in this browser and in no server backup, so it
// goes out right after it was made; without a connection it is tried again
// with a growing pause, and at once when the connection is back.

import type { Status } from "../shared/core";

/** What the outbox needs of the client (`WasmClient`; a stand-in in tests). */
export interface OutboxClient {
  status(): Status;
  syncNow(): Promise<unknown>;
}

export interface OutboxOptions {
  /** The current client: it changes when the account does. */
  client: () => OutboxClient;
  /** Called after every attempt with the sync's report (or the error of a failure), so open pages show the new state. */
  done: (report?: unknown, error?: unknown) => void;
  /** First and longest pause after a failed attempt, in ms (doubling in between). */
  retry: number;
  retryMax: number;
}

export class Outbox {
  readonly #o: OutboxOptions;
  #running = false;
  #wake: (() => void) | undefined;
  /** Waiting changes at the last failed attempt: more than that is worth a new one at once. */
  #failedWith = 0;

  constructor(options: OutboxOptions) {
    this.#o = options;
  }

  #waiting(): number {
    const s = this.#o.client().status();
    return s.lock === "unlocked" ? s.pendingWrites : 0;
  }

  /** Something may have changed: sends what waits. Cheap when nothing does. */
  kick(): void {
    const n = this.#waiting();
    if (n === 0) return;
    if (!this.#running) void this.#run();
    else if (n > this.#failedWith) this.#wake?.();
  }

  /** The connection is back: do not wait for the pause to end. */
  online(): void {
    this.#wake?.();
    this.kick();
  }

  async #run(): Promise<void> {
    this.#running = true;
    let pause = this.#o.retry;
    try {
      // Changes made while sending are taken along by the next round. A
      // locked vault ends the loop; the next change or unlock starts it.
      while (this.#waiting() > 0) {
        const before = this.#waiting();
        let failed = false;
        let report: unknown;
        let error: unknown;
        try {
          report = await this.#o.client().syncNow();
        } catch (e) {
          failed = true;
          error = e;
        }
        this.#o.done(report, error);
        // Also when a sync "worked" but sent nothing: never spin.
        if (!failed && this.#waiting() < before) {
          pause = this.#o.retry;
          continue;
        }
        if (this.#waiting() === 0) break;
        this.#failedWith = this.#waiting();
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, pause);
          this.#wake = () => {
            clearTimeout(timer);
            resolve();
          };
        });
        this.#wake = undefined;
        pause = Math.min(pause * 2, this.#o.retryMax);
      }
    } finally {
      this.#running = false;
      this.#failedWith = 0;
    }
  }
}
