// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Context menu, keyboard commands and the address bar keyword (E-05).
//
// - Right-click in a page field: fill the login, the username, the
//   password or the one-time code of the page's Match, or generate a new
//   password into the field. A click grants activeTab like the toolbar
//   button; the rules of fill.ts apply unchanged (Match only, https only,
//   unlocked only). When nothing could be done (locked, no Match) the
//   popup opens where the browser allows it, so the user sees why and can
//   choose; nothing is ever written into the page then.
// - Keyboard commands with the same actions (no default keys beyond the
//   popup's and the fill key; the user assigns them in the browser).
// - Address bar: "pr" and a few letters list matching item titles (only
//   while unlocked; titles only, never a secret); Enter opens the item in
//   the vault page.

import type { Localizer } from "../i18n";
import type { FieldRole } from "../shared/protocol";
import type { WebExt } from "../shared/webext";
import type { Core } from "./core";
import { fillByCommand, fillField, generateIntoField, type FieldOutcome } from "./fill";
import type { FillRecords } from "./saving";
import { escapeXml, menuEntries, omniboxMatches, PREFIX, type Action } from "./menu-items";

export { isAction } from "./menu-items";

const ROLE: Partial<Record<Action, FieldRole>> = { "fill-username": "username", "fill-password": "password", "fill-otp": "otp" };


/** Creates the menu afresh (both browsers keep entries across restarts differently). */
export async function registerMenus(api: WebExt, t: Localizer): Promise<void> {
  const menus = api.contextMenus;
  if (menus === undefined) return;
  await menus.removeAll().catch(() => undefined);
  for (const e of menuEntries(t)) {
    // The callback reads lastError so a duplicate after a race is not reported as unchecked.
    menus.create(e, () => {
      const seen: unknown = (api.runtime as { lastError?: unknown }).lastError;
      return seen;
    });
  }
}

/** Runs one action on the active tab; opens the popup when nothing could be done. */
export async function runAction(core: Core, api: WebExt, action: Action, fills?: FillRecords): Promise<FieldOutcome> {
  let outcome: FieldOutcome;
  if (action === "fill-login") {
    const r = await fillByCommand(core, api, fills);
    outcome = r.outcome === "filled" ? "filled" : r.outcome === "noPage" ? "noPage" : core.client.status().lock !== "unlocked" ? "locked" : "noItem";
  } else if (action === "generate-password") outcome = await generateIntoField(core, api);
  else outcome = await fillField(core, api, ROLE[action] ?? "username", fills);
  // Locked, or no Match for this page: the popup unlocks or offers the choice.
  if (outcome === "locked" || outcome === "noItem") await api.action.openPopup?.().catch(() => undefined);
  return outcome;
}

export function registerOmnibox(api: WebExt, t: Localizer, core: () => Promise<Core>): void {
  const box = api.omnibox;
  if (box === undefined) return;
  const firefox = api.runtime.getURL("").startsWith("moz-extension:");
  box.setDefaultSuggestion({ description: t.format("omnibox-default") });
  box.onInputChanged.addListener((text, suggest) => {
    void core()
      .then(async (c) => {
        if (c.client.status().lock !== "unlocked") {
          box.setDefaultSuggestion({ description: t.format("omnibox-locked") });
          return;
        }
        box.setDefaultSuggestion({ description: t.format("omnibox-default") });
        const items = await c.client.vaultList({ view: "all", sort: "lastUsed", tag: undefined, template: undefined });
        suggest(
          omniboxMatches(items, text).map((i) => {
            const label = i.host === undefined ? i.name : `${i.name} (${i.host})`;
            return { content: PREFIX + i.id, description: firefox ? label : escapeXml(label) };
          }),
        );
      })
      .catch(() => undefined);
  });
  box.onInputEntered.addListener((text) => {
    const id = text.startsWith(PREFIX) ? text.slice(PREFIX.length) : undefined;
    const hash = id !== undefined && /^[A-Za-z0-9_-]+$/.test(id) ? `#item=${id}` : "#items";
    void api.tabs.create({ url: api.runtime.getURL(`vault.html${hash}`) });
  });
}
