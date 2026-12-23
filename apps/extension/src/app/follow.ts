// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// How a page follows the background's pushes (ADR 0780). Two rules keep it
// from ever waiting for good: an answer is always shown, however many
// pushes came while it was under way; and one page has one request of a
// kind under way, with at most one more to follow.

import { useEffect, useRef, type Inputs } from "preact/hooks";
import { subscribe } from "../shared/channel";
import type { Status } from "../shared/core";
import type { AppState } from "../shared/protocol";

/** Runs `load` once at a time; any number of calls meanwhile are one more run afterwards. */
export class Runs {
  readonly #load: (again: boolean) => Promise<void>;
  #busy = false;
  #next = false;
  #ran = false;
  #stopped = false;

  /** @param load gets whether it ran before; a rejection only ends that run */
  constructor(load: (again: boolean) => Promise<void>) {
    this.#load = load;
  }

  get busy(): boolean {
    return this.#busy;
  }

  ask(): void {
    if (this.#stopped) return;
    if (this.#busy) {
      this.#next = true;
      return;
    }
    this.#busy = true;
    const again = this.#ran;
    this.#ran = true;
    void this.#load(again)
      .catch(() => undefined)
      .then(() => {
        this.#busy = false;
        if (!this.#next) return;
        this.#next = false;
        this.ask();
      });
  }

  stop(): void {
    this.#stopped = true;
  }
}

/** The app state of a page: asked for once, then kept current by status pushes. */
export class StateFollower {
  readonly #runs: Runs;
  readonly #show: (state: AppState) => void;
  #state: AppState | undefined;
  /** The last status pushed while a request was under way. */
  #heard: Status | undefined;
  #live = true;

  constructor(load: () => Promise<AppState>, show: (state: AppState) => void, failed: (e: unknown) => void) {
    this.#show = show;
    this.#runs = new Runs(async () => {
      this.#heard = undefined;
      try {
        const state = await load();
        if (!this.#live) return;
        this.#set(state);
      } catch (e) {
        if (this.#live) failed(e);
        return;
      }
      // Something changed while the answer was under way: which of the two is
      // newer is unknown, so ask once more. The answer stands until then.
      if (this.#heardOther()) this.#runs.ask();
    });
  }

  #heardOther(): boolean {
    return this.#heard !== undefined && JSON.stringify(this.#heard) !== JSON.stringify(this.#state?.status);
  }

  #set(state: AppState): void {
    this.#state = state;
    this.#show(state);
  }

  ask(): void {
    this.#runs.ask();
  }

  pushed(status: Status): void {
    if (this.#runs.busy) {
      this.#heard = status;
      return;
    }
    // A lock or an account change needs the full state (home seal, unlock
    // methods); anything else only replaces the status.
    if (this.#state?.status.lock !== status.lock) this.#runs.ask();
    else this.#set({ ...this.#state, status });
  }

  stop(): void {
    this.#live = false;
    this.#runs.stop();
  }
}

/**
 * Loads something the items decide: at once, again when `deps` change, and
 * after every "items" push. `live` is false once `deps` changed or the view
 * is gone: only then an answer is dropped. `again`: a push asked for it.
 */
export function useItemsLoad(load: (live: () => boolean, again: boolean) => Promise<void>, deps: Inputs): void {
  const current = useRef<Runs | undefined>(undefined);
  useEffect(() => {
    let live = true;
    const runs = new Runs((again) => load(() => live, again));
    current.current = runs;
    runs.ask();
    return () => {
      live = false;
      runs.stop();
    };
  }, deps);
  useEffect(
    () =>
      subscribe((push) => {
        if (push.kind === "items") current.current?.ask();
      }),
    [],
  );
}
