// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Secrets reach a page only when the user asks for one (show, copy, large
// display): the item view carries handles, the value comes from
// `vault.reveal` at that moment and is not kept in page state longer than
// the view that shows it.

import { request } from "../shared/channel";
import type { FieldView, ItemView } from "../shared/core";

/** The first field of this kind (protocol name, e.g. "password"). */
export function fieldOf(item: ItemView, kind: string): FieldView | undefined {
  return item.fields.find((f) => f.kind === kind);
}

/** The value of a field: plain values directly, hidden ones through the background. */
export async function fieldValue(field: FieldView): Promise<string | undefined> {
  if (field.value.kind === "plain") return field.value.value;
  if (field.value.kind === "hidden") return request("vault.reveal", { handle: field.value.handle });
  return undefined;
}

/**
 * Copies text to the clipboard. Clearing it after the set time needs a
 * context that outlives the popup (Chromium: the offscreen document), which
 * arrives with E-03; the confirmation says so (ADR 0605).
 */
export async function copyText(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
}
