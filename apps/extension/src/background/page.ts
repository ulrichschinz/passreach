// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The page the user is on: the active tab, read from the browser at the
// moment of each request. What the popup showed is only compared with it
// (ADR 0715): a page can navigate while a question stands, and an answer
// given for one site must not be applied to another.

import type { PageRef } from "../shared/protocol";
import type { WebExt } from "../shared/webext";

export interface ActivePage {
  /** null: the demo page of the fake client, in no tab. */
  tabId: number | null;
  origin: string;
  /** The whole address, for the match modes `prefix` and `regex`. */
  url: string;
  https: boolean;
}

export type TabPage = ActivePage & { tabId: number };

/** An http(s) address without user info (a phishing trick, never a site). */
function web(address: string | undefined): Omit<ActivePage, "tabId"> | undefined {
  if (address === undefined) return undefined;
  let u: URL;
  try {
    u = new URL(address);
  } catch {
    return undefined;
  }
  if ((u.protocol !== "https:" && u.protocol !== "http:") || u.username !== "" || u.password !== "") return undefined;
  return { origin: u.origin, url: u.href, https: u.protocol === "https:" };
}

/** The web page in the active tab, or undefined. */
export async function activeTab(api: WebExt): Promise<TabPage | undefined> {
  const [tab] = await api.tabs.query({ active: true, lastFocusedWindow: true });
  const page = web(tab?.url);
  return tab?.id === undefined || page === undefined ? undefined : { tabId: tab.id, ...page };
}

/** The active page; `demo` stands in when the active tab is no web page (fake client). */
export async function activePage(api: WebExt, demo: string | null): Promise<ActivePage | undefined> {
  const tab = await activeTab(api);
  if (tab !== undefined) return tab;
  const page = web(demo ?? undefined);
  return page === undefined ? undefined : { tabId: null, ...page };
}

/** Whether `page` is still the one the popup showed. */
export function isPage(page: ActivePage, seen: PageRef): boolean {
  return page.tabId === seen.tabId && page.origin === seen.origin;
}

/** The answer to a request about a page that is gone (the router's code "pageChanged"). */
export class PageChanged extends Error {}

/** The active page, if it is still the one the popup showed; else PageChanged. */
export async function samePage(api: WebExt, demo: string | null, seen: PageRef): Promise<ActivePage> {
  const page = await activePage(api, demo);
  if (page === undefined || !isPage(page, seen)) throw new PageChanged("another page");
  return page;
}
