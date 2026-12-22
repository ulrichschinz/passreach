// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Save new logins (E-06 basic, SCR-03 option B "badge only"): the parts of
// the background that need no browser, so they have unit tests.
//
// - `decide`: save, update or "already saved", run only when the user
//   opened the popup (rule prompt-no-oracle item 3: comparisons with
//   stored passwords never change anything the page can observe).
// - `FillRecords`: what PassReach filled into a tab, for the one no-badge
//   exception (item 2 (a)). It keeps a salted digest of the password,
//   never the password, so it may outlive a lock.
// - `newLoginDraft` / `passwordDraft`: the drafts the client gets.

import type { ItemDraft, ItemView } from "../shared/core";

/** A Match item of the page with the values the comparison needs (memory only, popup open only). */
export interface Known {
  id: string;
  username: string | undefined;
  password: string | undefined;
}

export type Verdict = { kind: "already"; id: string } | { kind: "update"; id: string } | { kind: "new" };

/**
 * SCR-02 rules 1, 2, 7 as amended by SCR-03: equal credentials on a Match
 * item are "already saved"; the same username with another password on a
 * Match item is an update; everything else is a new login. Without a
 * username (change-password or sudo form) items are identified by the
 * password only: an update only in a change-password form, by its
 * current password; else "already saved" or a new login.
 */
export function decide(username: string | undefined, password: string, hits: readonly Known[], current?: string): Verdict {
  if (username === undefined) {
    // A change-password form: the current password names the item to update.
    const changed = current === undefined || current === password ? undefined : hits.find((h) => h.password === current);
    if (changed !== undefined) return { kind: "update", id: changed.id };
    const same = hits.find((h) => h.password === password);
    return same === undefined ? { kind: "new" } : { kind: "already", id: same.id };
  }
  const user = username.trim();
  const sameUser = hits.filter((h) => (h.username ?? "").trim() === user);
  const same = sameUser.find((h) => h.password === password);
  if (same !== undefined) return { kind: "already", id: same.id };
  const first = sameUser[0];
  return first === undefined ? { kind: "new" } : { kind: "update", id: first.id };
}

/** A submitted login waiting for the user's answer in the popup (memory only, dropped on lock). */
export interface Held {
  id: string;
  origin: string;
  username: string | undefined;
  password: string;
  kind: "new" | "update";
  itemId: string | undefined;
  until: number;
}

/** A new login item for `origin` (09 §6.2 "Speichern"). */
export function newLoginDraft(origin: string, username: string | undefined, password: string, labels: { username: string; password: string }): ItemDraft {
  const host = new URL(origin).hostname;
  const fields: ItemDraft["fields"] = [];
  if (username !== undefined && username !== "") fields.push({ fieldId: undefined, kind: "username", label: labels.username, section: undefined, sensitive: false, value: { kind: "set", value: username } });
  fields.push({ fieldId: undefined, kind: "password", label: labels.password, section: undefined, sensitive: true, value: { kind: "set", value: password } });
  return { template: "login", name: host, fields, uris: [{ uri: origin, matchMode: "host" }], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined };
}

/** The draft that changes only the password of `item` (09 §6.2 "Aktualisieren"); every other value is kept. */
export function passwordDraft(item: ItemView, password: string, label: string): ItemDraft {
  const s = item.summary;
  const fields: ItemDraft["fields"] = item.fields.map((f) => ({ fieldId: f.fieldId, kind: f.kind, label: f.label, section: f.section, sensitive: f.sensitive, value: { kind: "keep" } }));
  const at = fields.findIndex((f) => f.kind === "password");
  const existing = fields[at];
  if (existing !== undefined) fields[at] = { ...existing, value: { kind: "set", value: password } };
  else fields.push({ fieldId: undefined, kind: "password", label, section: undefined, sensitive: true, value: { kind: "set", value: password } });
  return { template: s.template, name: s.name, fields, uris: item.uris, tags: s.tags, notes: item.notes, favorite: s.favorite, reprompt: s.reprompt, sigilOverride: item.sigilOverride };
}

/** The item with its TOTP field set to `uri` (added when missing); every other field keeps its value. */
export function totpDraft(item: ItemView, uri: string, label: string): ItemDraft {
  const s = item.summary;
  const fields: ItemDraft["fields"] = item.fields.map((f) => ({ fieldId: f.fieldId, kind: f.kind, label: f.label, section: f.section, sensitive: f.sensitive, value: { kind: "keep" } }));
  const at = fields.findIndex((f) => f.kind === "totp");
  const existing = fields[at];
  if (existing !== undefined) fields[at] = { ...existing, value: { kind: "set", value: uri } };
  else fields.push({ fieldId: undefined, kind: "totp", label, section: undefined, sensitive: true, value: { kind: "set", value: uri } });
  return { template: s.template, name: s.name, fields, uris: item.uris, tags: s.tags, notes: item.notes, favorite: s.favorite, reprompt: s.reprompt, sigilOverride: item.sigilOverride };
}

interface FillRecord {
  origin: string;
  username: string | undefined;
  digest: string;
  until: number;
}

const hex = (b: ArrayBuffer): string => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");

/**
 * What PassReach filled into each tab's top frame (SCR-03 item 2 (a)):
 * a submission of exactly those values raises no badge. Keyed by tab;
 * the password only as SHA-256 over a per-process random salt.
 */
export class FillRecords {
  readonly #records = new Map<number, FillRecord>();
  readonly #salt = crypto.getRandomValues(new Uint8Array(32));
  readonly #ttl: number;

  constructor(ttlMs: number) {
    this.#ttl = ttlMs;
  }

  async #digest(password: string): Promise<string> {
    const pw = new TextEncoder().encode(password);
    const data = new Uint8Array(this.#salt.length + pw.length);
    data.set(this.#salt);
    data.set(pw, this.#salt.length);
    return hex(await crypto.subtle.digest("SHA-256", data));
  }

  async note(tabId: number, origin: string, username: string | undefined, password: string | undefined, now = Date.now()): Promise<void> {
    if (password === undefined || password === "") return;
    this.#records.set(tabId, { origin, username, digest: await this.#digest(password), until: now + this.#ttl });
  }

  /** Whether this submission is exactly what PassReach filled (no badge); true only once per fill. */
  async filled(tabId: number, origin: string, username: string | undefined, password: string, now = Date.now()): Promise<boolean> {
    const r = this.#records.get(tabId);
    if (r === undefined) return false;
    if (now > r.until) {
      this.#records.delete(tabId);
      return false;
    }
    if (r.origin !== origin) return false;
    if (username !== undefined && r.username !== undefined && username.trim() !== r.username.trim()) return false;
    if ((await this.#digest(password)) !== r.digest) return false;
    // The first submission it covers uses the record up (spec/protocol.md
    // §13, 2 (a)); one that came in meanwhile has taken it.
    return this.#records.get(tabId) === r && this.#records.delete(tabId);
  }

  forget(tabId: number): void {
    this.#records.delete(tabId);
  }
}

/** storage.session key of the hashed "never for this site" list (SCR-03 item 2 (b)). */
export const NEVER_KEY = "neverSaveHashes";

/** A host as kept in the hashed list: SHA-256, never the host in clear. */
export async function neverHash(host: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`passreach-never-save\u0000${host.toLowerCase()}`)));
}
