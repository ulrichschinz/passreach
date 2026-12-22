// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The fill content script (fill.js, E-05 sprint cut). The background
// injects it on demand (scripting.executeScript, activeTab) into the top
// frame of the active tab only after the user chose to fill, then sends
// one FillCommand. It adds nothing to the page and keeps nothing: the
// values live only for the duration of one message.
//
// Checks of its own, on top of the background's (spec/protocol.md §13):
// - it answers in the top frame; in a subframe only a command that names
//   exactly that frame's origin (sent after the user confirmed it by name);
// - it fills only if its own origin equals the one the background checked
//   (the tab may have navigated in between);
// - never in a document with an opaque origin (a CSP `sandbox`: hosts use it
//   for untrusted uploads), whatever its address says (ADR 0716);
// - only messages from this extension (runtime.onMessage carries no page
//   messages; the sender id is checked anyway).

import { crossOriginFrames, fillDocument, fillNewPassword, fillOtp } from "./detect";
import { fillFocused } from "./field";
import type { FieldCommand, FillCommand, FillReport, NewPasswordCommand } from "../shared/protocol";
import type { MessageSender } from "../shared/webext";

interface RuntimeLike {
  id: string;
  onMessage: {
    addListener(cb: (message: unknown, sender: MessageSender, sendResponse: (r: unknown) => void) => boolean | undefined): void;
  };
}

const targetsOk = (c: Record<string, unknown>): boolean => c["targets"] === undefined || (Array.isArray(c["targets"]) && c["targets"].every((t) => typeof t === "string"));

function isCommand(m: unknown): m is FillCommand {
  if (typeof m !== "object" || m === null) return false;
  const c = m as Record<string, unknown>;
  const optText = (v: unknown) => v === undefined || typeof v === "string";
  return c["v"] === 1 && c["kind"] === "fill.do" && targetsOk(c) && (c["anyForm"] === undefined || typeof c["anyForm"] === "boolean") && typeof c["origin"] === "string" && optText(c["username"]) && optText(c["password"]) && optText(c["otp"]) && optText(c["frame"]);
}

function isNewPasswordCommand(m: unknown): m is NewPasswordCommand {
  if (typeof m !== "object" || m === null) return false;
  const c = m as Record<string, unknown>;
  return c["v"] === 1 && c["kind"] === "fill.newPassword" && targetsOk(c) && typeof c["origin"] === "string" && typeof c["password"] === "string";
}

function isFieldCommand(m: unknown): m is FieldCommand {
  if (typeof m !== "object" || m === null) return false;
  const c = m as Record<string, unknown>;
  return c["v"] === 1 && c["kind"] === "fill.field" && targetsOk(c) && typeof c["origin"] === "string" && typeof c["value"] === "string" && (c["role"] === "username" || c["role"] === "password" || c["role"] === "otp") && (c["repeat"] === undefined || typeof c["repeat"] === "boolean");
}

const g = globalThis as { browser?: { runtime?: RuntimeLike }; chrome?: { runtime?: RuntimeLike }; __passreachFill?: boolean };
const runtime = g.browser?.runtime ?? g.chrome?.runtime;

// Injected again at every fill: register the listener once per document.
// In a subframe (only injected after the user confirmed a cross-origin
// login frame by name) it answers only a command naming exactly its own
// origin, and stays silent otherwise, so the top frame and other frames
// cannot take the answer.
const top = window === window.top;
/** The document's own origin, if it has one: a sandboxed document keeps its address but not its origin. */
const here = (): string | undefined => (window.origin === location.origin ? location.origin : undefined);

function fillLogin(message: FillCommand): FillReport {
  if (here() === undefined || here() !== (message.frame ?? message.origin)) return { username: false, password: false, ...(here() === undefined ? { opaque: true } : {}) };
  const options = { targets: message.targets ?? [], anyForm: message.anyForm === true };
  const report: FillReport = fillDocument(document, message.username, message.password, options);
  if (message.frame !== undefined || report.password || report.blocked !== undefined || report.unsure === true || report.destructive === true) return report;
  // The code step after a login: no password field here, but a one-time-code
  // field (autocomplete=one-time-code, digit boxes, hints).
  if (message.otp !== undefined) {
    const code = fillOtp(document, message.otp, options.targets);
    report.otp = code.filled;
    if (code.blocked !== undefined) report.blocked = code.blocked;
  }
  if (report.username || report.otp === true || report.blocked !== undefined) return report;
  const frames = crossOriginFrames(document);
  if (frames.length > 0) report.frames = frames;
  return report;
}

if (runtime !== undefined && g.__passreachFill !== true) {
  g.__passreachFill = true;
  runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== runtime.id) return undefined;
    // A generated password for a sign-up or change-password form (07 §4.4):
    // top frame only, same origin as the background checked.
    if (isNewPasswordCommand(message)) {
      if (top) sendResponse(here() === message.origin ? fillNewPassword(document, message.password, message.targets) : { filled: 0 });
      return undefined;
    }
    // One value into the focused field (context menu, keyboard command):
    // top frame only, and only on the origin the background checked.
    if (isFieldCommand(message)) {
      if (top) sendResponse(here() === message.origin ? fillFocused(document, message.role, message.value, message.repeat === true, message.targets) : { filled: false });
      return undefined;
    }
    if (!isCommand(message)) return undefined;
    const mine = message.frame === undefined ? top : !top && window.parent === window.top && here() === message.frame;
    if (mine) sendResponse(fillLogin(message));
    return undefined;
  });
}
