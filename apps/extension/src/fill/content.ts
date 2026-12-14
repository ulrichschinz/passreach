// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The fill content script (fill.js, E-05 sprint cut). The background
// injects it on demand (scripting.executeScript, activeTab) into the top
// frame of the active tab only after the user chose to fill, then sends
// one FillCommand. It adds nothing to the page and keeps nothing: the
// values live only for the duration of one message.
//
// Checks of its own, on top of the background's (spec/protocol.md §13):
// - it runs only in the top frame (never in an iframe, cross-origin or not);
// - it fills only if its own origin equals the one the background checked
//   (the tab may have navigated in between);
// - only messages from this extension (runtime.onMessage carries no page
//   messages; the sender id is checked anyway).

import { fillDocument, fillOtp } from "./detect";
import type { FillCommand, FillReport } from "../shared/protocol";
import type { MessageSender } from "../shared/webext";

interface RuntimeLike {
  id: string;
  onMessage: {
    addListener(cb: (message: unknown, sender: MessageSender, sendResponse: (r: unknown) => void) => boolean | undefined): void;
  };
}

function isCommand(m: unknown): m is FillCommand {
  if (typeof m !== "object" || m === null) return false;
  const c = m as Record<string, unknown>;
  const optText = (v: unknown) => v === undefined || typeof v === "string";
  return c["v"] === 1 && c["kind"] === "fill.do" && typeof c["origin"] === "string" && optText(c["username"]) && optText(c["password"]) && optText(c["otp"]);
}

const g = globalThis as { browser?: { runtime?: RuntimeLike }; chrome?: { runtime?: RuntimeLike }; __passreachFill?: boolean };
const runtime = g.browser?.runtime ?? g.chrome?.runtime;

// Injected again at every fill: register the listener once per document.
if (runtime !== undefined && g.__passreachFill !== true && window === window.top) {
  g.__passreachFill = true;
  runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== runtime.id || !isCommand(message)) return undefined;
    const none: FillReport = { username: false, password: false };
    if (window !== window.top || location.origin !== message.origin) {
      sendResponse(none);
      return undefined;
    }
    const report: FillReport = fillDocument(document, message.username, message.password);
    // The code step after a login: no password field here, but a
    // one-time-code field (autocomplete=one-time-code, digit boxes, hints).
    if (message.otp !== undefined && !report.password && report.blocked === undefined) report.otp = fillOtp(document, message.otp);
    sendResponse(report);
    return undefined;
  });
}
