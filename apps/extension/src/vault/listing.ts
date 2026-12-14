// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Pure helpers of the vault list (p-vault-w1): tags as typed, adding and
// removing tags and folders, and the empty state per view. No DOM, so the
// unit tests run them directly.

import type { ListView } from "../shared/core";
import type { AppTextId } from "../app/texts";

/** The tags of a comma-separated line: trimmed, without empties and repeats. */
export function parseTags(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(",")) {
    const tag = raw.trim().replace(/^#/, "").replace(/\s*\/\s*/g, "/").replace(/^\/+|\/+$/g, "");
    if (tag !== "" && !out.includes(tag)) out.push(tag);
  }
  return out;
}

/** The address to open from an item, only for http(s) and never a pattern; else undefined. */
export function openable(uri: string, matchMode: string): string | undefined {
  if (matchMode === "regex" || matchMode === "never") return undefined;
  try {
    const u = new URL(uri.includes("://") ? uri : `https://${uri}`);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : undefined;
  } catch {
    return undefined;
  }
}

/** Tags after adding or removing one; the order of the others stays. */
export function changeTags(tags: readonly string[], tag: string, add: boolean): string[] {
  if (add) return tags.includes(tag) ? [...tags] : [...tags, tag];
  // Removing a folder removes its sub-tags too.
  return tags.filter((x) => x !== tag && !x.startsWith(`${tag}/`));
}

/** The empty-state text for a list: a search or tag finds nothing, else the view's own text. */
export function emptyText(view: ListView, searching: boolean, tagged: boolean): AppTextId {
  if (searching) return "health-none";
  if (tagged) return "vault-empty-tag";
  return EMPTY[view];
}

/** What an empty list says, per view (docs/09: every empty state explains and points on). */
const EMPTY: { readonly [V in ListView]: AppTextId } = {
  all: "vault-empty-all",
  favorites: "vault-empty-favorites",
  codes: "vault-empty-codes",
  passkeys: "vault-empty-passkeys",
  cards: "vault-empty-cards",
  notes: "vault-empty-notes",
  archive: "vault-empty-archive",
  trash: "vault-empty-trash",
};
