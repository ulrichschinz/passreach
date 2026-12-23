// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// What a conflict refers to and the value the item has there now
// (ADR 0731). The names of keys and field parts are pr-client's
// (`real/edits.rs`).

import type { ConflictView, FieldValue, ItemDraft, ItemView } from "../shared/core";

/** What a conflict is about, taken apart. */
export type Target = { of: "field"; fieldId: string } | { of: "part"; part: string; fieldId: string } | { of: "key"; key: string };

export function targetOf(c: Pick<ConflictView, "target">): Target {
  if (c.target.kind === "field") return { of: "field", fieldId: c.target.fieldId };
  const part = /^field-([^:]+):(.+)$/.exec(c.target.key);
  if (part?.[1] !== undefined && part[2] !== undefined) return { of: "part", part: part[1], fieldId: part[2] };
  return { of: "key", key: c.target.key };
}

const plain = (value: string): FieldValue => ({ kind: "plain", value });

/**
 * The value the item has now: "deleted" when the field or address is gone,
 * undefined when this version cannot show it.
 */
export function currentValue(item: ItemView, c: ConflictView): FieldValue | "deleted" | undefined {
  const target = targetOf(c);
  if (target.of !== "key") {
    const f = item.fields.find((x) => x.fieldId === target.fieldId);
    if (f === undefined) return "deleted";
    if (target.of === "field") return f.value;
    if (target.part === "label") return plain(f.label);
    if (target.part === "kind") return plain(f.kind);
    if (target.part === "sensitive") return plain(String(f.sensitive));
    if (target.part === "section") return plain(f.section ?? "");
    return undefined;
  }
  const s = item.summary;
  switch (target.key) {
    case "name":
      return plain(s.name);
    case "notes":
      return plain(item.notes);
    case "template":
      return plain(s.template);
    case "favorite":
      return plain(String(s.favorite));
    case "reprompt":
      return plain(String(s.reprompt));
    case "archived":
      return plain(String(s.archived));
    case "uris": {
      // The other value is "address (mode)": the same address as it is now.
      if (c.other.kind !== "plain") return undefined;
      const address = c.other.value.replace(/ \([a-z]+\)$/, "");
      const now = item.uris.find((u) => u.uri === address);
      return now === undefined ? "deleted" : plain(`${now.uri} (${now.matchMode})`);
    }
    default:
      return undefined;
  }
}

/**
 * Whether something the form removed is still in the saved item, because it
 * changed elsewhere meanwhile (spec §7.2: changed wins over deleted). Such a
 * removal leaves no conflict entry, so the user is told.
 */
export function removalKept(shown: ItemView, draft: ItemDraft, saved: ItemView): boolean {
  const field = shown.fields.some((f) => !draft.fields.some((x) => x.fieldId === f.fieldId) && saved.fields.some((x) => x.fieldId === f.fieldId));
  const address = shown.uris.some((u) => !draft.uris.some((x) => x.uri === u.uri) && saved.uris.some((x) => x.uri === u.uri));
  return field || address || (shown.notes !== "" && draft.notes === "" && saved.notes !== "");
}
