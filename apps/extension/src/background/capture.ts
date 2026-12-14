// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Registers the capture content script (capture.js, E-06) for all web
// pages in Komfort mode (07 §4.1 point 4), and only when the user granted
// the optional permission for all sites. In Streng mode, or without the
// permission, it is not registered: then only a fill brings it into the
// tab (fill.ts), and a login typed by hand raises no badge.

import type { WebExt } from "../shared/webext";

export const CAPTURE_ID = "passreach-capture";
/** The optional host permission Komfort asks for (manifest OPTIONAL_HOSTS). */
export const ALL_SITES = ["https://*/*", "http://*/*"];

/** Brings the registration in line with the mode and the permission. */
export async function syncCapture(api: WebExt, mode: string | undefined): Promise<boolean> {
  const s = api.scripting;
  if (s?.registerContentScripts === undefined || s.unregisterContentScripts === undefined || s.getRegisteredContentScripts === undefined) return false;
  const granted = mode === "comfort" && api.permissions !== undefined && (await api.permissions.contains({ origins: ALL_SITES }).catch(() => false));
  const present = (await s.getRegisteredContentScripts({ ids: [CAPTURE_ID] }).catch(() => [])).length > 0;
  if (granted && !present) {
    await s.registerContentScripts([{ id: CAPTURE_ID, matches: ALL_SITES, js: ["capture.js"], allFrames: false, runAt: "document_idle", persistAcrossSessions: true }]);
  } else if (!granted && present) {
    await s.unregisterContentScripts({ ids: [CAPTURE_ID] });
  }
  return granted;
}
