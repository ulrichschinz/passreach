// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// An item whose newest version cannot be read (spec/protocol.md §6.4): it
// stays in every list, marked, with its last readable version. Without one
// it has no name, and the mark takes the place of the name.

import type { ShownItem } from "./protocol";

/** Title and second line of an item in a list; `mark` is the text "Damaged". */
export function rowText(item: Pick<ShownItem, "name" | "subtitle" | "damagedBy">, mark: string): { title: string; detail?: string } {
  const own = item.subtitle === undefined ? {} : { detail: item.subtitle };
  if (item.damagedBy === undefined) return { title: item.name, ...own };
  if (item.name === "") return { title: mark };
  return { title: item.name, detail: item.subtitle === undefined ? mark : `${mark} · ${item.subtitle}` };
}
