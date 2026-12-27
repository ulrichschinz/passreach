// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The submitted logins that wait for the user's answer in the popup (ADR
// 0781). In memory only, each at most CAPTURE_MS, a limited number, and all
// gone on lock. Every one keeps the origin the browser named for its page:
// it is only ever saved for that origin, wherever the user is by then.

import { CAPTURE_MS, HELD_MAX, HELD_PER_SITE } from "../shared/limits";

/** A login submission as the content script reports it, with the browser's origin. */
export interface Submission {
  origin: string;
  username: string | undefined;
  /** The current password of a change-password form (identifies the item to update). */
  current?: string;
  password: string;
}

/** A submission that waits for the user's answer. */
export interface Held extends Submission {
  readonly id: string;
  /** Dropped after this time (ms since 1970). */
  until: number;
  /** Save or update; decided only when the popup opens (prompt-no-oracle item 3). */
  verdict?: { kind: "new" } | { kind: "update"; itemId: string };
}

/** What the comparison with the vault found (saving.ts `decide`). */
type Found = { kind: "new" } | { kind: "update" | "already"; id: string };

/**
 * Whether `a` and `b`, two submissions of one origin, are the same login
 * typed again: the later one then replaces the earlier. Compares only what
 * pages submitted, never anything stored. The user name tells accounts apart,
 * without one the current password of a change-password form; the password
 * does not, two accounts can share it. "maybe": the same password, but one of
 * the two did not say the name (or the current password).
 */
function sameLogin(a: Submission, b: Submission): boolean | "maybe" {
  if (a.origin !== b.origin) return false;
  if (a.username !== undefined && b.username !== undefined) return a.username === b.username;
  const currents = a.current === b.current;
  if (a.username === b.username && currents) return true;
  if (a.password !== b.password) return false;
  return currents || a.current === undefined || b.current === undefined ? "maybe" : false;
}

export class HeldLogins {
  /** Oldest first. */
  #list: Held[] = [];
  /** Counts the locks: an answer that was under way brings nothing back after one. */
  #cleared = 0;
  #timer: ReturnType<typeof setTimeout> | undefined;
  readonly #siteOf: (host: string) => string;
  readonly #expired: () => void;

  /**
   * @param siteOf the registrable domain of a host, for the limit per site
   * @param expired called when the time of one ran out (the toolbar badge)
   */
  constructor(siteOf: (host: string) => string, expired: () => void) {
    this.#siteOf = siteOf;
    this.#expired = expired;
  }

  add(s: Submission, now = Date.now()): void {
    const until = now + CAPTURE_MS;
    // Of several accounts it may be, only the latest: the others keep waiting.
    const maybe = this.#list.filter((h) => sameLogin(h, s) === "maybe").at(-1);
    const same = this.#list.filter((h) => h === maybe || sameLogin(h, s) === true);
    this.#list = this.#list.filter((h) => !same.includes(h));
    const last = same.filter((h) => h.password === s.password).at(-1);
    const next: Held = { ...s, id: newId(), until };
    if (last !== undefined) {
      // The same password again, perhaps without the name the first form had.
      if (s.username === undefined && last.username !== undefined) next.username = last.username;
      if (s.current === undefined && last.current !== undefined) next.current = last.current;
    }
    this.#list.push(next);
    this.#limit();
    this.#schedule();
  }

  /** What waits, newest first. */
  all(now = Date.now()): Held[] {
    this.#sweep(now);
    return [...this.#list].reverse();
  }

  get size(): number {
    this.#sweep(Date.now());
    return this.#list.length;
  }

  get(id: string): Held | undefined {
    this.#sweep(Date.now());
    return this.#list.find((h) => h.id === id);
  }

  drop(id: string): void {
    this.#list = this.#list.filter((h) => h.id !== id);
    this.#schedule();
  }

  /** "Never for this site": everything of that host. */
  dropHost(host: string): void {
    this.#list = this.#list.filter((h) => new URL(h.origin).hostname !== host);
    this.#schedule();
  }

  /**
   * Takes one out while its answer is carried out, so it cannot be answered
   * twice. `back` returns it after a failure, unless the vault was locked or
   * the login was submitted again meanwhile.
   */
  take(id: string): { held: Held; back: () => void } | undefined {
    const held = this.get(id);
    if (held === undefined) return undefined;
    const cleared = this.#cleared;
    this.drop(id);
    return {
      held,
      back: () => {
        if (cleared !== this.#cleared || this.#list.some((h) => sameLogin(h, held) !== false)) return;
        this.#list.unshift(held);
        this.#limit();
        this.#schedule();
      },
    };
  }

  /**
   * Compares one with the vault and keeps the verdict; one that is stored
   * already goes. Undefined if it is no longer held afterwards: a lock or a
   * newer submission during the comparison wins.
   */
  async judge(held: Held, compare: () => Promise<Found>): Promise<Found | undefined> {
    const found = await compare();
    if (this.get(held.id) !== held) return undefined;
    if (found.kind === "already") this.drop(held.id);
    else held.verdict = found.kind === "update" ? { kind: "update", itemId: found.id } : { kind: "new" };
    return found;
  }

  /** The vault locks: nothing stays (07 §4.3). */
  clear(): void {
    this.#cleared += 1;
    this.#list = [];
    this.#schedule();
  }

  /**
   * Keeps the number small. The site that holds the most gives its oldest,
   * so a page that submits by script pushes out its own, not another site's.
   */
  #limit(): void {
    for (;;) {
      const bySite = new Map<string, Held[]>();
      for (const h of this.#list) {
        const site = this.#siteOf(new URL(h.origin).hostname);
        bySite.set(site, [...(bySite.get(site) ?? []), h]);
      }
      const most = [...bySite.values()].reduce<Held[]>((a, b) => (b.length > a.length ? b : a), []);
      if (most.length <= HELD_PER_SITE && this.#list.length <= HELD_MAX) return;
      this.#list = this.#list.filter((h) => h !== most[0]);
    }
  }

  #sweep(now: number): void {
    if (this.#list.some((h) => now > h.until)) this.#list = this.#list.filter((h) => now <= h.until);
  }

  /** The time limit holds also when nobody looks. */
  #schedule(): void {
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    this.#timer = undefined;
    if (this.#list.length === 0) return;
    const next = Math.min(...this.#list.map((h) => h.until));
    this.#timer = setTimeout(() => {
      const before = this.#list.length;
      this.#sweep(Date.now());
      this.#schedule();
      // A timer can fire a moment before the clock is there; then the next one tells.
      if (this.#list.length < before) this.#expired();
    }, Math.max(0, next - Date.now()) + 1);
  }
}

function newId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => x.toString(16).padStart(2, "0")).join("");
}
