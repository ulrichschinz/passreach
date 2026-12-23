// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Secrets reach a page only when the user asks for one (show, copy, large
// display): the item view carries handles, the value comes from
// `vault.reveal` at that moment and is not kept in page state longer than
// the view that shows it.

import { request } from "../shared/channel";
import { confirmed } from "./PasswordDialog";
import type { FieldView, ItemView } from "../shared/core";
import type { TextId } from "../ui/text";
import type { Args } from "../i18n";
import type { AppTextId } from "./texts";

/** The first field of this kind (protocol name, e.g. "password"). */
export function fieldOf(item: ItemView, kind: string): FieldView | undefined {
  return item.fields.find((f) => f.kind === kind);
}

/** The value of a field: plain values directly, hidden ones through the background (which may ask for the master password again). */
export async function fieldValue(field: FieldView): Promise<string | undefined> {
  if (field.value.kind === "plain") return field.value.value;
  if (field.value.kind === "hidden") {
    const { handle } = field.value;
    return confirmed(() => request("vault.reveal", { handle }));
  }
  return undefined;
}

/**
 * Copies text to the clipboard and asks the background to clear it after
 * the set time (E-03: the background outlives the popup; Chromium uses an
 * offscreen document). Returns the clear time (epoch ms), or null when
 * clearing is off or the background could not schedule it.
 */
export async function copyText(text: string): Promise<number | null> {
  await navigator.clipboard.writeText(text);
  try {
    return (await request("clipboard.copied", {})).until;
  } catch {
    return null;
  }
}

/** The confirmation after a copy: when the clipboard is cleared, or that clearing is off. */
export function copiedText(t: (id: AppTextId, args?: Args) => string, until: number | null): string {
  if (until === null) return t("popup-copied-uncleared");
  return t("popup-copied-clears", { seconds: Math.max(1, Math.round((until - Date.now()) / 1000)) });
}

/** The labels templates give these kinds (pr-client); user-made labels stay as they are. */
const TEMPLATE_LABELS: Readonly<Record<string, { label: string; text: TextId }>> = {
  username: { label: "Username", text: "field-username" },
  password: { label: "Password", text: "field-password" },
};

/**
 * A field's label in the page's language when it is the template's own
 * label (critique 1, m2: "Username" in the German vault); a label the user
 * wrote is data and shown as written.
 */
export function fieldLabel(t: (id: TextId) => string, field: Pick<FieldView, "kind" | "label">): string {
  const known = TEMPLATE_LABELS[field.kind];
  return known !== undefined && field.label === known.label ? t(known.text) : field.label;
}
