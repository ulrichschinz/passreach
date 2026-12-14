// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Clearing the clipboard after a copy (07 §2 "Zwischenablage automatisch
// leeren", 09 §4 Docht). The page copies within the user's gesture; the
// clearing needs a context that outlives the popup:
//   - Chromium: an offscreen document (reason CLIPBOARD) that holds the
//     timer and clears with a copy event carrying an empty string, then
//     closes itself;
//   - Firefox: the event page has a DOM and clears the same way.
// The clipboard is cleared unconditionally when the time is up (reading it
// to compare would need the clipboardRead permission); a newer copy from
// PassReach restarts the timer. Locking clears at once.

import type { WebExt } from "../shared/webext";

/** The message the offscreen document understands (and nothing else does). */
export const OFFSCREEN_MESSAGE = "passreach.offscreen.clipboard";

interface OffscreenApi {
  createDocument(p: { url: string; reasons: string[]; justification: string }): Promise<void>;
  hasDocument?(): Promise<boolean>;
}

/** Writes an empty string to the clipboard through a copy event (no focus or gesture needed with clipboardWrite). */
export function clearWithCopyEvent(doc: Document): boolean {
  const onCopy = (e: ClipboardEvent) => {
    e.clipboardData?.setData("text/plain", "");
    e.preventDefault();
  };
  doc.addEventListener("copy", onCopy, { capture: true });
  try {
    // The Clipboard API needs a focused document; the offscreen document and
    // the event page never have focus, so this is the only way there.
    // eslint-disable-next-line @typescript-eslint/no-deprecated
    return doc.execCommand("copy");
  } finally {
    doc.removeEventListener("copy", onCopy, { capture: true });
  }
}

export class ClipboardClearer {
  private timer: ReturnType<typeof setTimeout> | undefined;
  /** Firefox: keeps the event page awake while a clear is pending (any API call resets its idle timer, ADR 0310). */
  private awake: ReturnType<typeof setInterval> | undefined;
  private until: number | undefined;

  constructor(
    private readonly api: WebExt,
    private readonly browser: "chromium" | "firefox",
  ) {}

  /** Schedules a clear `secs` from now; returns the clear time (epoch ms), or null if clearing is off. */
  async schedule(secs: number): Promise<number | null> {
    if (!Number.isFinite(secs) || secs <= 0) return null;
    const at = Date.now() + Math.round(secs * 1000);
    this.until = at;
    if (this.browser === "firefox") {
      if (this.timer !== undefined) clearTimeout(this.timer);
      this.awake ??= setInterval(() => {
        void this.api.runtime.getPlatformInfo().catch(() => undefined);
      }, 10_000);
      this.timer = setTimeout(() => {
        this.timer = undefined;
        this.until = undefined;
        this.sleep();
        clearWithCopyEvent(document);
      }, at - Date.now());
      return at;
    }
    await this.offscreen({ op: "schedule", at });
    return at;
  }

  /** Clears now if a clear is pending (on lock). */
  async clearNow(): Promise<void> {
    if (this.until === undefined) return;
    this.until = undefined;
    if (this.browser === "firefox") {
      if (this.timer !== undefined) clearTimeout(this.timer);
      this.timer = undefined;
      this.sleep();
      clearWithCopyEvent(document);
      return;
    }
    await this.offscreen({ op: "clear" }).catch(() => undefined);
  }

  private sleep(): void {
    if (this.awake !== undefined) clearInterval(this.awake);
    this.awake = undefined;
  }

  private async offscreen(msg: { op: "schedule"; at: number } | { op: "clear" }): Promise<void> {
    const off = (this.api as unknown as { offscreen?: OffscreenApi }).offscreen;
    if (off === undefined) throw new Error("no offscreen API");
    const has = off.hasDocument === undefined ? false : await off.hasDocument();
    if (!has) {
      try {
        await off.createDocument({ url: "offscreen.html", reasons: ["CLIPBOARD"], justification: "Clear copied passwords from the clipboard after the set time." });
      } catch (e) {
        // A document created in the meantime by a second call is fine.
        if (!String(e).includes("single offscreen")) throw e;
      }
    }
    await this.api.runtime.sendMessage({ [OFFSCREEN_MESSAGE]: msg });
  }
}
