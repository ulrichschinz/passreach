// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Chromium's offscreen document for clearing the clipboard (background/
// clipboard.ts). It holds no secret: it only knows when to write an empty
// string, and closes itself afterwards. It answers only the background's
// own message (sender.id is this extension, no tab).

import { clearWithCopyEvent, OFFSCREEN_MESSAGE } from "../background/clipboard";
import { requireWebext } from "../shared/webext";

const api = requireWebext();
let timer: ReturnType<typeof setTimeout> | undefined;

function clearAndClose(): void {
  timer = undefined;
  clearWithCopyEvent(document);
  window.close();
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== api.runtime.id || sender.tab !== undefined) return undefined;
  if (typeof message !== "object" || message === null || !(OFFSCREEN_MESSAGE in message)) return undefined;
  const msg = (message as Record<string, unknown>)[OFFSCREEN_MESSAGE] as { op?: unknown; at?: unknown };
  if (timer !== undefined) clearTimeout(timer);
  if (msg.op === "schedule" && typeof msg.at === "number") {
    timer = setTimeout(clearAndClose, Math.max(0, msg.at - Date.now()));
  } else if (msg.op === "clear") {
    clearAndClose();
  }
  sendResponse(true);
  return undefined;
});
