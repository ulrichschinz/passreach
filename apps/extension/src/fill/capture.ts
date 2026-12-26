// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The capture content script (capture.js, E-06 basic, SCR-03 option B
// "badge only"). In Komfort mode the background registers it for all
// sites (scripting.registerContentScripts, after the user granted the
// optional host permission); it also comes along with every fill. It
// notices a submitted login (form submit, a click on a submit button,
// Enter in a field of the form) and reports the values to the background
// in one message. It adds nothing to the page, reads no answer and keeps
// nothing: what the page can observe never depends on the vault
// (rule prompt-no-oracle, spec/protocol.md §13; SCR-04 rule 6).
//
// Pages also send logins by a script, from a button that submits nothing, a
// link or a plain box (ADR 0824). Such a click counts only for a password
// that is still what the user typed or had PassReach make up: a page cannot
// make an offer of it with one that its own script put there (ADR 0837).
// The user name is the page's word, as everywhere: many pages set it.

import { captureLogin, closestAcross, holdsPassword, notePasswords, scopeOfField, sendsByScript, typedPasswords, valueOf } from "./detect";

interface RuntimeLike {
  sendMessage(message: unknown): Promise<unknown> | undefined;
}

const g = globalThis as { browser?: { runtime?: RuntimeLike }; chrome?: { runtime?: RuntimeLike }; __passreachCapture?: boolean; __passreachMade?: (el: HTMLInputElement, value: string) => void };
const runtime = g.browser?.runtime ?? g.chrome?.runtime;

/** One report per submission: a click and the submit it causes are one. */
let last = { key: "", at: 0 };

/** Reports what `scope` holds; with `allowed` only if it holds for the password. */
function report(scope: HTMLFormElement | Document, allowed?: (password: string) => boolean): void {
  if (runtime === undefined) return;
  const found = captureLogin(document, scope);
  if (found === undefined || allowed?.(found.password) === false) return;
  const key = `${found.username ?? ""}\u0000${found.password}`;
  const now = Date.now();
  if (key === last.key && now - last.at < 2000) return;
  last = { key, at: now };
  const message = { v: 1, kind: "save.capture", params: { username: found.username ?? null, password: found.password, current: found.current ?? null } };
  try {
    // Fire and forget: the answer is constant and never read.
    void runtime.sendMessage(message)?.catch(() => undefined);
  } catch {
    // The extension was reloaded: this script is orphaned.
  }
}

// The page may clobber or replace these on its elements (DOM clobbering): use the prototypes'.
// eslint-disable-next-line @typescript-eslint/unbound-method -- called with .call
const getAttribute: (this: Element, name: string) => string | null = Element.prototype.getAttribute;
const attr = (el: Element, name: string): string => getAttribute.call(el, name) ?? "";

/** What the user really clicked or typed into: the window sees only the host of an open shadow root. */
const innermost = (e: Event): EventTarget | null => e.composedPath()[0] ?? e.target;
/**
 * The password fields the user typed into, each with digests of its value at
 * the last key, as it was and without blanks around it: no value is kept.
 * The page cannot read this.
 */
const typed = new WeakMap<HTMLInputElement, readonly string[]>();
let typedAny = false;
const salt = crypto.getRandomValues(new Uint32Array(2));
/** A salted digest, to notice another value. Not a cryptographic one: those of the browser answer too late for a click. */
function digest(value: string): string {
  return Array.from(salt, (seed) => {
    let h = seed;
    for (let i = 0; i < value.length; i++) h = Math.imul(h ^ value.charCodeAt(i), 0x01000193) ^ (h >>> 15);
    return (h >>> 0).toString(16);
  }).join("-");
}
/** `value` in `el` is the user's: typed, or made by PassReach at the user's word. */
function noteTyped(el: HTMLInputElement, value = valueOf(el)): void {
  typed.set(el, [digest(value), digest(value.trim())]);
  typedAny = true;
  // The page's own handlers run after this and may cut it to their length:
  // the beginning of what the user typed is still the user's. Some put the
  // old value back only for a moment, so the whole one counts on.
  setTimeout(() => {
    const now = valueOf(el);
    if (now !== "" && now !== value && (value.startsWith(now) || value.trim().startsWith(now))) typed.set(el, [...(typed.get(el) ?? []), digest(now)]);
  });
}
/** Whether a field still holds what the user typed into it, if only shortened at its ends. */
const stillTyped = (el: HTMLInputElement): boolean => typed.get(el)?.includes(digest(valueOf(el))) === true;

/** The page may show a password as text any moment: remember its boxes while they are some. */
function noteBoxes(e: Event): void {
  for (const n of e.composedPath()) if (n instanceof Document || n instanceof ShadowRoot) notePasswords(n);
}

function scopeOf(el: Element | null): HTMLFormElement | Document {
  const form = el === null ? null : closestAcross(el, "form");
  return form instanceof HTMLFormElement ? form : document;
}

function isSubmitControl(el: Element): boolean {
  const type = attr(el, "type").toLowerCase();
  if (el instanceof HTMLButtonElement) return type === "submit" || type === "";
  if (el instanceof HTMLInputElement) return type === "submit" || type === "image";
  return attr(el, "role") === "button";
}

// A sandboxed document has the host's address but not its origin: nothing
// submitted there is a login of that host.
if (runtime !== undefined && g.__passreachCapture !== true && window === window.top && window.origin === location.origin) {
  g.__passreachCapture = true;
  g.__passreachMade = noteTyped; // for field.ts: a password it made up
  // Capture phase on the window: the page cannot stop it before us.
  window.addEventListener(
    "submit",
    (e) => {
      if (e.isTrusted && e.target instanceof HTMLFormElement) report(e.target);
    },
    true,
  );
  window.addEventListener(
    "click",
    (e) => {
      const target = innermost(e);
      if (!e.isTrusted || !(target instanceof Element)) return;
      noteBoxes(e);
      const control = closestAcross(target, "button, input, [role=button]");
      if (control !== null && isSubmitControl(control)) report(scopeOf(control));
      else if (typedAny) {
        const mine = typedPasswords(document, stillTyped);
        const field = mine.find((el) => sendsByScript(document, target, el));
        // The form may hold more passwords than the one typed: what is reported must be one of the user's.
        if (field !== undefined) report(scopeOfField(field, document), (password) => mine.some((el) => valueOf(el) === password));
      }
    },
    true,
  );
  window.addEventListener(
    "input",
    (e) => {
      const target = innermost(e);
      if (!e.isTrusted || !(target instanceof HTMLInputElement)) return;
      noteBoxes(e);
      if (holdsPassword(target)) noteTyped(target);
    },
    true,
  );
  window.addEventListener(
    "keydown",
    (e) => {
      const target = innermost(e);
      if (!e.isTrusted || e.key !== "Enter" || !(target instanceof HTMLInputElement)) return;
      report(scopeOf(target));
    },
    true,
  );
}
