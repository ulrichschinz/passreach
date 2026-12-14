// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Login-form detection and filling for the content script (E-05, sprint
// cut). Self-contained (no imports), so tests can load it into a page as
// it is. Scope: simple login forms (one username/email field and one
// password field) and the steps of a two-step login (only the username or
// only the password visible). Only visible, enabled, editable fields of
// the frame the script runs in are considered; hidden fields are never
// filled (a page could otherwise collect values the user never sees).

export interface LoginFields {
  username: HTMLInputElement | undefined;
  password: HTMLInputElement | undefined;
}

const TEXTLIKE = new Set(["text", "email", "tel", ""]);
const USER_HINT = /user|e-?mail|login|account|konto|benutzer|kennung|anmelde|nutzer|identifier|\bid\b|kunden/i;
const NOT_USER_HINT = /search|suche|query|\bq\b|otp|one-?time|code|tan\b|captcha|coupon|gutschein|plz|zip|phone-?verif|vorname|nachname|first|last|name-?given|family|street|strasse|city|stadt/i;
const NEW_PW_HINT = /new|neu|confirm|repeat|wiederhol|bestätig|again|register|signup|create/i;

/** Whether the user can see and edit this input. */
export function usable(el: HTMLInputElement): boolean {
  if (el.disabled || el.readOnly) return false;
  if (el.type === "hidden") return false;
  if (el.getClientRects().length === 0) return false;
  const r = el.getBoundingClientRect();
  if (r.width < 2 || r.height < 2) return false;
  // Walk up: visibility/opacity tricks on any ancestor hide the field.
  for (let n: Element | null = el; n !== null; n = n.parentElement) {
    const cs = getComputedStyle(n);
    if (cs.visibility === "hidden" || cs.visibility === "collapse" || cs.display === "none") return false;
    if (Number(cs.opacity) < 0.1) return false;
  }
  // Off-screen (moved far outside the document).
  if (r.right < -1000 || r.bottom < -1000) return false;
  return true;
}

function hints(el: HTMLInputElement): string {
  const label = el.labels !== null ? Array.from(el.labels, (l) => l.textContent).join(" ") : "";
  return [el.name, el.id, el.getAttribute("placeholder") ?? "", el.getAttribute("aria-label") ?? "", label].join(" ");
}

function autocompleteTokens(el: HTMLInputElement): string[] {
  return (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter((t) => t !== "");
}

function isOneTimeCode(el: HTMLInputElement): boolean {
  return autocompleteTokens(el).includes("one-time-code");
}

function isPasswordField(el: HTMLInputElement): boolean {
  return el.type === "password" && !isOneTimeCode(el) && !/cvv|cvc|pin\b|tan\b/i.test(`${el.name} ${el.id}`);
}

function isNewPassword(el: HTMLInputElement): boolean {
  const ac = autocompleteTokens(el);
  if (ac.includes("current-password")) return false;
  if (ac.includes("new-password")) return true;
  return NEW_PW_HINT.test(`${el.name} ${el.id} ${el.getAttribute("placeholder") ?? ""}`);
}

function userScore(el: HTMLInputElement): number {
  if (!TEXTLIKE.has(el.type)) return -1;
  if (isOneTimeCode(el)) return -1;
  const ac = autocompleteTokens(el);
  if (ac.includes("off") && ac.length > 1) return -1;
  if (ac.includes("username")) return 10;
  if (ac.includes("email")) return 8;
  if (ac.some((t) => t.startsWith("cc-") || t === "one-time-code" || t.startsWith("address") || t === "postal-code" || t === "given-name" || t === "family-name" || t === "name")) return -1;
  const h = hints(el);
  if (el.type === "search" || NOT_USER_HINT.test(`${el.name} ${el.id}`)) return -1;
  if (el.type === "email") return 7;
  if (USER_HINT.test(h)) return 5;
  return 1;
}

function inputsOf(root: ParentNode): HTMLInputElement[] {
  return Array.from(root.querySelectorAll("input")).filter(usable);
}

/** The username field that belongs to `password`: the best candidate before it in its form (or the document). */
function usernameFor(password: HTMLInputElement, doc: Document): HTMLInputElement | undefined {
  const scope: ParentNode = password.form ?? doc;
  const all = inputsOf(scope);
  const at = all.indexOf(password);
  const before = at < 0 ? all : all.slice(0, at);
  let best: HTMLInputElement | undefined;
  let bestScore = 0;
  // Nearest preceding candidate wins on equal score.
  for (const el of before) {
    const s = userScore(el);
    if (s > 0 && s >= bestScore) {
      best = el;
      bestScore = s;
    }
  }
  return best;
}

/** Finds the login fields of a document. */
export function detect(doc: Document): LoginFields {
  const visible = inputsOf(doc);
  const passwords = visible.filter(isPasswordField);
  if (passwords.length > 0) {
    // Prefer a current-password field; a form with only new-password
    // fields (sign-up) still gets the first one, the user asked to fill.
    const current = passwords.filter((p) => !isNewPassword(p));
    const password = current[0] ?? passwords[0];
    return { username: password === undefined ? undefined : usernameFor(password, doc), password };
  }
  // Step one of a two-step login: one username-like field, no password.
  let best: HTMLInputElement | undefined;
  let bestScore = 4; // needs a real hint (username/email), not just "a text field"
  for (const el of visible) {
    const s = userScore(el);
    if (s > bestScore) {
      best = el;
      bestScore = s;
    }
  }
  return { username: best, password: undefined };
}

/** Writes a value the way a typing user would, so framework-bound inputs notice it. */
export function setValue(el: HTMLInputElement, value: string): void {
  el.focus();
  // The prototype's setter, not the element's own: a framework (React)
  // that shadows `value` on the element would otherwise miss the change.
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
  // eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the element as `this`
  if (descriptor?.set !== undefined) Reflect.apply(descriptor.set, el, [value]);
  else el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

/** Detects and fills; returns which fields were written. */
export function fillDocument(doc: Document, username: string | undefined, password: string | undefined): { username: boolean; password: boolean } {
  const f = detect(doc);
  const out = { username: false, password: false };
  if (f.username !== undefined && username !== undefined && username !== "") {
    setValue(f.username, username);
    out.username = true;
  }
  if (f.password !== undefined && password !== undefined && password !== "") {
    setValue(f.password, password);
    out.password = true;
  }
  return out;
}
