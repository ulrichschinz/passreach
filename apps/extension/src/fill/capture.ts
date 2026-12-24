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
// link or a plain box (ADR 0824). Such a click counts only after the user
// typed into a password field of this page: a page cannot make an offer of
// it with values that its own script put there.

import { captureLogin, closestAcross, holdsPassword, notePasswords, scopeOfField, sendsByScript, typedPasswords } from "./detect";

interface RuntimeLike {
  sendMessage(message: unknown): Promise<unknown> | undefined;
}

const g = globalThis as { browser?: { runtime?: RuntimeLike }; chrome?: { runtime?: RuntimeLike }; __passreachCapture?: boolean };
const runtime = g.browser?.runtime ?? g.chrome?.runtime;

/** One report per submission: a click and the submit it causes are one. */
let last = { key: "", at: 0 };

function report(scope: HTMLFormElement | Document): void {
  if (runtime === undefined) return;
  const found = captureLogin(document, scope);
  if (found === undefined) return;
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
/** The password fields the user typed into (the elements, no values). */
const typed = new WeakSet<HTMLInputElement>();
let typedAny = false;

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
        const field = typedPasswords(document, (el) => typed.has(el)).find((el) => sendsByScript(document, target, el));
        if (field !== undefined) report(scopeOfField(field, document));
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
      if (!holdsPassword(target)) return;
      typed.add(target);
      typedAny = true;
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
