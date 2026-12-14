// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The pure parts of menus.ts (E-05): menu entries, action ids and the
// address bar matching, kept free of the client so they can be tested alone.

import type { Localizer } from "../i18n";

/** The actions of the menu and the commands, by id (menu id = command name). */
export const ACTIONS = ["fill-login", "fill-username", "fill-password", "fill-otp", "generate-password"] as const;
export type Action = (typeof ACTIONS)[number];

const TITLE: Record<Action, string> = {
  "fill-login": "menu-fill-login",
  "fill-username": "menu-fill-username",
  "fill-password": "menu-fill-password",
  "fill-otp": "menu-fill-otp",
  "generate-password": "menu-generate",
};

export function isAction(id: unknown): id is Action {
  return typeof id === "string" && (ACTIONS as readonly string[]).includes(id);
}

/** The menu entries: the four fills, a separator, the generator; editable fields only. */
export function menuEntries(t: Localizer): { id: string; title?: string; type?: "separator"; contexts: string[] }[] {
  const entry = (a: Action) => ({ id: a, title: t.format(TITLE[a]), contexts: ["editable"] });
  return [entry("fill-login"), entry("fill-username"), entry("fill-password"), entry("fill-otp"), { id: "sep-generate", type: "separator", contexts: ["editable"] }, entry("generate-password")];
}

/** Up to five items whose title or host contains `text` (case-insensitive), for the address bar. */
export function omniboxMatches(items: readonly { id: string; name: string; host?: string | undefined }[], text: string): { id: string; name: string; host?: string | undefined }[] {
  const q = text.trim().toLowerCase();
  if (q === "") return [];
  return items.filter((i) => i.name.toLowerCase().includes(q) || (i.host ?? "").toLowerCase().includes(q)).slice(0, 5);
}

/** Address bar suggestions carry the item id; Enter on one opens it. */
export const PREFIX = "item:";

/** Omnibox descriptions are XML in Chromium: escape the title. */
export function escapeXml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}

