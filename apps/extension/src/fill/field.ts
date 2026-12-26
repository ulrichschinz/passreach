// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// One value into the focused field (E-05: context menu and keyboard
// commands). The user right-clicked or focused the field, so the target is
// the focused element, followed into open shadow roots. Fail closed, with
// the same checks as the login fill (detect.ts): the value goes only into a
// field the user can see, whose type fits it, in a form that submits to
// this site; a password never lands in a field that shows its text.

import type { FieldRole } from "../shared/protocol";
import { focusedElement, foreignTargets, setValue, usable } from "./detect";

const FIT: Record<FieldRole, readonly string[]> = {
  username: ["text", "email", "tel", ""],
  password: ["password"],
  otp: ["text", "tel", "number", "password", ""],
};

/** Whether `el` may take a value of `role`: a visible, writable input of a fitting type. */
export function fits(el: Element | null, role: FieldRole): el is HTMLInputElement {
  if (el === null || el.localName !== "input") return false;
  const input = el as HTMLInputElement;
  const type = (input.getAttribute("type") ?? "").toLowerCase();
  return FIT[role].includes(type) && usable(input);
}

/**
 * Tells the capture script (capture.ts), if it runs in this document, that
 * PassReach made up the password `value` for `el`. It is not saved yet: the save
 * offer is its only way into the vault, so it counts like one the user
 * typed (ADR 0837). Both scripts share a world of their own, which the page
 * cannot reach.
 */
function noteMade(el: HTMLInputElement, value: string): void {
  (globalThis as { __passreachMade?: (el: HTMLInputElement, value: string) => void }).__passreachMade?.(el, value);
}

/**
 * Writes `value` into the focused field if it fits `role`; reports whether
 * it did, or in `blocked` the foreign origins the form would send it to
 * (`targets`: those the background accepted).
 */
export function fillFocused(doc: Document, role: FieldRole, value: string, repeat = false, targets: readonly string[] = []): { filled: boolean; blocked?: string[] } {
  const el = focusedElement(doc);
  if (!fits(el, role)) return { filled: false };
  const blocked = foreignTargets(doc, el, undefined, targets);
  if (blocked.length > 0) return { filled: false, blocked };
  setValue(el, value);
  if (repeat) noteMade(el, value);
  // A new password: the form's empty "repeat" field gets it too (sign-up, change).
  if (repeat && el.form !== null) {
    for (const other of Array.from(el.form.elements)) {
      if (other !== el && fits(other, "password") && other.value === "") setValue(other, value);
    }
    el.focus();
  }
  return { filled: true };
}
