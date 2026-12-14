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

import { captureLogin } from "./detect";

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
  const message = { v: 1, kind: "save.capture", params: { username: found.username ?? null, password: found.password } };
  try {
    // Fire and forget: the answer is constant and never read.
    void runtime.sendMessage(message)?.catch(() => undefined);
  } catch {
    // The extension was reloaded: this script is orphaned.
  }
}

function scopeOf(el: Element | null): HTMLFormElement | Document {
  const form = el?.closest("form");
  return form instanceof HTMLFormElement ? form : document;
}

function isSubmitControl(el: Element): boolean {
  if (el instanceof HTMLButtonElement) return el.type === "submit" || (el.form === null && el.closest("form") === null);
  if (el instanceof HTMLInputElement) return el.type === "submit" || el.type === "image";
  return el.getAttribute("role") === "button";
}

if (runtime !== undefined && g.__passreachCapture !== true && window === window.top) {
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
      if (!e.isTrusted || !(e.target instanceof Element)) return;
      const control = e.target.closest("button, input, [role=button]");
      if (control !== null && isSubmitControl(control)) report(scopeOf(control));
    },
    true,
  );
  window.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted || e.key !== "Enter" || !(e.target instanceof HTMLInputElement)) return;
      report(scopeOf(e.target));
    },
    true,
  );
}
