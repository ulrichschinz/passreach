// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The toolbar button (docs/09 §5): the logo, desaturated with a closed
// centre while locked or without an account, brass when unlocked; a badge
// when a submitted login waits to be saved (07 §4.3: the badge is the only
// sign, nothing in the page). The hit count on the badge needs the page's
// address, which E-05 gets with the Komfort permission (ADR 0607).

import type { LockState } from "../shared/core";
import type { WebExt } from "../shared/webext";
import { themes } from "../../../../design/dist/tokens";

/** Badge: brass on ink (09 §5 "Zahl auf Tinte"), the same in both themes. */
const BADGE_INK = themes.nacht["bg.canvas"];
const BADGE_TEXT = themes.nacht["brass"];

/** The icon files of build/icons.mjs, per state and size. */
export function iconPaths(lock: LockState): Record<string, string> {
  const state = lock === "unlocked" ? "unlocked" : "locked";
  return Object.fromEntries([16, 32, 48].map((n) => [String(n), `icons/${state}-${String(n)}.png`]));
}

/** What the button shows for a lock state and a waiting save. */
export function indication(lock: LockState, saveWaiting: boolean): { icon: Record<string, string>; badge: string } {
  return { icon: iconPaths(lock), badge: saveWaiting ? "+" : "" };
}

/** Applies an indication; a browser that refuses one part keeps the rest. */
export async function indicate(api: WebExt, lock: LockState, saveWaiting: boolean): Promise<void> {
  const shown = indication(lock, saveWaiting);
  await api.action.setIcon({ path: shown.icon }).catch(() => undefined);
  // Firefox: the sidebar header and View > Sidebar show the same state (E-11).
  await api.sidebarAction?.setIcon?.({ path: shown.icon }).catch(() => undefined);
  await api.action.setBadgeBackgroundColor({ color: BADGE_INK }).catch(() => undefined);
  await api.action.setBadgeTextColor?.({ color: BADGE_TEXT }).catch(() => undefined);
  await api.action.setBadgeText({ text: shown.badge }).catch(() => undefined);
}
