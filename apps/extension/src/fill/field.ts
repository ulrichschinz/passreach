// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// One value into the focused field (E-05: context menu and keyboard
// commands). The user right-clicked or focused the field, so the target is
// the focused element, followed into open shadow roots. Fail closed: the
// value goes only into an enabled, writable input whose type fits it; a
// password never lands in a field that shows its text.

import type { FieldRole } from "../shared/protocol";
import { setValue } from "./detect";

const FIT: Record<FieldRole, readonly string[]> = {
  username: ["text", "email", "tel", ""],
  password: ["password"],
  otp: ["text", "tel", "number", "password", ""],
};

/** The focused element of `doc`, through open shadow roots (not into frames). */
export function focusedElement(doc: Document): Element | null {
  let el: Element | null = doc.activeElement;
  for (let inner = el?.shadowRoot?.activeElement; inner !== undefined && inner !== null; inner = el.shadowRoot?.activeElement) el = inner;
  return el;
}

/** Whether `el` may take a value of `role`. */
export function fits(el: Element | null, role: FieldRole): el is HTMLInputElement {
  if (el === null || el.tagName !== "INPUT") return false;
  const input = el as HTMLInputElement;
  if (input.disabled || input.readOnly) return false;
  const type = (input.getAttribute("type") ?? "").toLowerCase();
  return FIT[role].includes(type);
}

/** Writes `value` into the focused field if it fits `role`; reports whether it did. */
export function fillFocused(doc: Document, role: FieldRole, value: string, repeat = false): boolean {
  const el = focusedElement(doc);
  if (!fits(el, role)) return false;
  setValue(el, value);
  // A new password: the form's empty "repeat" field gets it too (sign-up, change).
  if (repeat && el.form !== null) {
    for (const other of Array.from(el.form.elements)) {
      if (other !== el && fits(other, "password") && other.value === "") setValue(other, value);
    }
    el.focus();
  }
  return true;
}
