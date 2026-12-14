// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Who sent a message, decided only from what the browser reports
// (runtime.MessageSender: id, url, origin, frameId, tab), never from the
// message (04 §6.2 rule 4, ADR 0601). Pure, so the rules have unit tests.

import { PAGE_PATHS, type PageKind } from "../shared/protocol";
import type { MessageSender } from "../shared/webext";

export type Sender =
  | { kind: PageKind; inTab: boolean }
  | { kind: "content"; tabId: number; frameId: number; origin: string };

export type Refusal =
  | "foreign-extension"
  | "no-url"
  | "origin-mismatch"
  | "unknown-page"
  | "framed-page"
  | "not-a-web-page"
  | "no-tab";

export type Classified = { ok: true; sender: Sender } | { ok: false; refusal: Refusal };

export interface Self {
  /** runtime.id */
  id: string;
  /** The origin of the extension's own pages, from runtime.getURL(""). */
  origin: string;
}

const SCHEMES = new Set(["https:", "http:", "chrome-extension:", "moz-extension:"]);

/**
 * `scheme://host[:port]` of a URL with one of the schemes above, else
 * undefined (data:, about:, blob:, file: and other opaque or local URLs).
 * Built by hand: URL.origin is "null" for the extension schemes outside
 * the browser (Node runs the unit tests).
 */
export function originOf(url: string): string | undefined {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return undefined;
  }
  if (!SCHEMES.has(u.protocol) || u.host === "" || u.username !== "" || u.password !== "") return undefined;
  return `${u.protocol}//${u.host}`;
}

function pathOf(url: string): string {
  return new URL(url).pathname;
}

/**
 * Classifies a sender:
 * - `sender.id` must be this extension (another extension, or a page
 *   through `externally_connectable`, is refused);
 * - the origin comes from `sender.url`; where the browser also reports
 *   `sender.origin` (Chromium), both must agree;
 * - an extension page is one of the known pages, at the top of its tab
 *   (`frameId` 0) or in a view without a tab (popup, side panel, sidebar);
 * - anything else is a content script: an http(s) frame of a tab with a
 *   frame id. In E-00 the allow-table gives content scripts nothing.
 */
export function classify(sender: MessageSender, self: Self): Classified {
  if (sender.id !== self.id) return { ok: false, refusal: "foreign-extension" };
  if (sender.url === undefined) return { ok: false, refusal: "no-url" };
  const origin = originOf(sender.url);
  if (origin === undefined) return { ok: false, refusal: "not-a-web-page" };
  if (sender.origin !== undefined && sender.origin !== origin) return { ok: false, refusal: "origin-mismatch" };

  if (origin === self.origin) {
    const path = pathOf(sender.url);
    // Own keys only: "/__proto__" or "/toString" name no page.
    const page = Object.hasOwn(PAGE_PATHS, path) ? PAGE_PATHS[path] : undefined;
    if (page === undefined) return { ok: false, refusal: "unknown-page" };
    const inTab = sender.tab !== undefined;
    // In a tab the page must be the top frame. Without a tab (popup, side
    // panel, sidebar) the browser reports frame 0 or nothing; a frame id
    // above 0 means our page is embedded somewhere.
    if (sender.frameId !== undefined && sender.frameId !== 0) return { ok: false, refusal: "framed-page" };
    return { ok: true, sender: { kind: page, inTab } };
  }

  const scheme = new URL(sender.url).protocol;
  if (scheme !== "https:" && scheme !== "http:") return { ok: false, refusal: "not-a-web-page" };
  const tabId = sender.tab?.id;
  if (tabId === undefined || sender.frameId === undefined) return { ok: false, refusal: "no-tab" };
  return { ok: true, sender: { kind: "content", tabId, frameId: sender.frameId, origin } };
}

/**
 * Whether a port may receive the background's pushes: only the "events"
 * port of one of the extension's own pages; a content script, another
 * extension or a port of any other name is disconnected.
 */
export function acceptsEventPort(name: string, sender: MessageSender | undefined, self: Self): boolean {
  if (name !== "events" || sender === undefined) return false;
  const who = classify(sender, self);
  return who.ok && who.sender.kind !== "content";
}
