// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Live sync (S-07, ADR 0780): follows the server's event stream while the
// vault is unlocked, so a change on another device shows up here at once.
//
// The stream only says what happens while it is open. So a sync comes first
// after every unlock, every error and every end of the stream, and its
// report is told like that of any other sync: `watchOnce` would sync too
// where it has to log in, but keeps that report to itself.

import type { Status } from "../shared/core";

/** What the live sync needs of the client (`WasmClient`; a stand-in in tests). */
export interface LiveClient {
  status(): Status;
  liveSync(): boolean;
  syncNow(): Promise<unknown>;
  /** Waits for a change and syncs: its report, or undefined if the stream ended without one. */
  watchOnce(): Promise<unknown>;
}

export interface LiveOptions {
  client: LiveClient;
  /** Whether `client` is still the client of this background. */
  current: () => boolean;
  /** After every sync: its report, or undefined and the error if it (or the stream) failed. */
  done: (report?: unknown, error?: unknown) => void;
  /** First and longest pause after an error, in ms (doubling in between). */
  retry: number;
  retryMax: number;
  /** How often a locked vault is looked at, in ms. */
  locked: number;
}

export class Live {
  readonly #o: LiveOptions;
  #wake: (() => void) | undefined;

  constructor(options: LiveOptions) {
    this.#o = options;
  }

  /** The connection is back: do not wait for the pause to end. */
  online(): void {
    this.#wake?.();
  }

  /** Runs until the client is replaced. */
  async run(): Promise<void> {
    const { client, current, done, retry, retryMax, locked: lookEvery } = this.#o;
    let pause = retry;
    let caughtUp = false;
    while (current() && client.liveSync()) {
      if (client.status().lock !== "unlocked") {
        caughtUp = false;
        await new Promise((r) => setTimeout(r, lookEvery));
        continue;
      }
      let watching: number | undefined;
      let locked = false;
      try {
        if (!caughtUp) {
          const report = await client.syncNow();
          if (!current()) return;
          caughtUp = true;
          done(report);
        }
        watching = performance.now();
        const report = await client.watchOnce();
        if (!current()) return;
        if (report !== undefined) {
          pause = retry;
          done(report);
          continue;
        }
      } catch (e) {
        if (!current()) return;
        locked = client.status().lock !== "unlocked" || (e as { error?: { kind?: unknown } } | null)?.error?.kind === "locked";
        if (!locked) done(undefined, e);
      }
      caughtUp = false;
      // A lock ends a sync or the stream, and that is no failure: no pause
      // that grows, and what the last sync said of the server still holds.
      if (locked) {
        await new Promise((r) => setTimeout(r, lookEvery));
        continue;
      }
      // Only a stream that lasted shows that all is well again: where one is
      // cut at once although a sync works, this must not become a busy loop.
      if (watching !== undefined && performance.now() - watching > pause) pause = retry;
      await this.#sleep(pause);
      pause = Math.min(pause * 2, retryMax);
    }
  }

  async #sleep(ms: number): Promise<void> {
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, ms);
      this.#wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
    this.#wake = undefined;
  }
}
