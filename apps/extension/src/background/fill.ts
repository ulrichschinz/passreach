// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Basic fill (E-05, sprint cut): the background side. It decides whether
// an item may be filled into the active tab (spec/protocol.md §13, SCR-02),
// injects the content script into the tab's top frame only, and hands it
// the values. Secrets are revealed only here, only after the checks, and
// never logged.
//
// Rules applied:
// - Match (the client's "hits" for the tab's origin): fill at once.
// - Related: only with the popup's "related" confirmation.
// - Unrelated, and every plain-http page: only with the "unrelated"
//   confirmation (the popup's warning). `http` never matches an `https`
//   item; the client's matching already guarantees that.
// - Top frame only: iframes (cross-origin or not) are never filled in
//   this cut; the content script checks its own origin once more.
// - The fill record (SCR-03 item 2 (a)): a later submission of exactly
//   the filled values raises no save badge (saving.ts, FillRecords).
// Left out in this cut: "remember for this site", fields in iframes.

import type { FillConfirm, FillCommand, FillReport, FillResult } from "../shared/protocol";
import { PROTOCOL_VERSION } from "../shared/protocol";
import type { FieldView } from "../shared/core";
import type { WebExt } from "../shared/webext";
import { parseOrigin, registrableDomain, type Core } from "./core";
import type { FillRecords } from "./saving";

/**
 * The client's candidates for `origin`: the real and fake clients classify
 * with the full rules of `pr-match` (C-08: Public Suffix List, match modes,
 * SCR-02). Only a client that answers `Unsupported` gets a strict stand-in:
 * a hit only for an https page on the default port whose host equals the
 * item's host exactly, related for the same registrable domain (PSL),
 * everything else unrelated (confirmation).
 */
async function candidates(core: Core, origin: string): Promise<{ hits: string[]; related: string[] }> {
  try {
    const f = await core.client.autofillCandidates({ kind: "web", origin: parseOrigin(origin), url: undefined });
    return { hits: f.hits.map((c) => c.item.id), related: f.related.map((c) => c.item.id) };
  } catch (e) {
    if (typeof e !== "object" || e === null || (e as { errorCode?: unknown }).errorCode !== "Unsupported") throw e;
  }
  const u = new URL(origin);
  const host = u.hostname.toLowerCase();
  const reg = registrableDomain(host);
  const items = await core.client.vaultList({ view: "all", sort: "lastUsed", tag: undefined, template: undefined });
  const hits: string[] = [];
  const related: string[] = [];
  for (const item of items) {
    const h = item.host?.toLowerCase();
    if (h === undefined) continue;
    if (h === host && u.protocol === "https:" && u.port === "") hits.push(item.id);
    else if (reg !== undefined && registrableDomain(h) === reg) related.push(item.id);
  }
  return { hits, related };
}

const NOTHING = { username: false, password: false };
const result = (outcome: FillResult["outcome"], r: FillReport = NOTHING): FillResult => ({ outcome, username: r.username, password: r.password });

/** The http(s) origin of the active tab, or undefined. */
async function activeTab(api: WebExt): Promise<{ tabId: number; origin: string; https: boolean } | undefined> {
  const [tab] = await api.tabs.query({ active: true, lastFocusedWindow: true });
  if (tab?.id === undefined || tab.url === undefined) return undefined;
  let u: URL;
  try {
    u = new URL(tab.url);
  } catch {
    return undefined;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return undefined;
  if (u.username !== "" || u.password !== "") return undefined;
  return { tabId: tab.id, origin: u.origin, https: u.protocol === "https:" };
}

async function reveal(core: Core, field: FieldView | undefined): Promise<string | undefined> {
  if (field === undefined) return undefined;
  if (field.value.kind === "plain") return field.value.value;
  if (field.value.kind === "hidden") return core.client.vaultReveal(field.value.handle);
  return undefined;
}

/** The level the page has for this item: what confirmation filling needs. */
async function needed(core: Core, origin: string, https: boolean, id: string): Promise<FillConfirm> {
  const found = await candidates(core, origin);
  if (!https) return "unrelated";
  if (found.hits.includes(id)) return "none";
  if (found.related.includes(id)) return "related";
  return "unrelated";
}

const RANK: Record<FillConfirm, number> = { none: 0, related: 1, unrelated: 2 };

/** Fills item `id` into the active tab if `confirm` covers its level. */
export async function fillItem(core: Core, api: WebExt, id: string, confirm: FillConfirm, fills?: FillRecords): Promise<FillResult> {
  const tab = await activeTab(api);
  if (tab === undefined) return result("noPage");
  if (core.client.status().lock !== "unlocked") return result("noPage");
  const need = await needed(core, tab.origin, tab.https, id);
  if (RANK[confirm] < RANK[need]) return result("needsConfirm");

  const item = await core.client.vaultGet(id);
  const username = await reveal(core, item.fields.find((f) => f.kind === "username") ?? item.fields.find((f) => f.kind === "email"));
  const password = await reveal(core, item.fields.find((f) => f.kind === "password"));
  if ((username ?? "") === "" && (password ?? "") === "") return result("noSecret");

  if (api.scripting === undefined) return result("noForm");
  try {
    await api.scripting.executeScript({ target: { tabId: tab.tabId, frameIds: [0] }, files: ["fill.js", "capture.js"] });
  } catch {
    // No permission for this tab (activeTab not granted) or a page the
    // browser protects: nothing filled.
    return result("noForm");
  }
  // An item with a TOTP also carries its current code: on the code step
  // after the login (no password field, a one-time-code field) the same
  // fill puts the code there. Computed only now, after the checks above.
  let otp: string | undefined;
  if (item.fields.some((f) => f.kind === "totp")) {
    try {
      otp = (await core.client.totpCode(id)).code;
    } catch {
      otp = undefined;
    }
  }
  const command: FillCommand = { v: PROTOCOL_VERSION, kind: "fill.do", origin: tab.origin, username, password, ...(otp === undefined ? {} : { otp }) };
  let reply: unknown;
  try {
    reply = await api.tabs.sendMessage(tab.tabId, command, { frameId: 0 });
  } catch {
    return result("noForm");
  }
  const r = reply as Partial<FillReport> | undefined;
  const report: FillReport = { username: r?.username === true, password: r?.password === true, ...(r?.otp === true ? { otp: true } : {}) };
  // The form would post to another origin: refused (ADR 0692).
  if (Array.isArray(r?.blocked) && r.blocked.length > 0) return result("needsConfirm");
  if (report.password) await fills?.note(tab.tabId, tab.origin, report.username ? username : undefined, password);
  return result(report.username || report.password || report.otp === true ? "filled" : "noForm", report);
}

/** The keyboard command: fills the page's first Match (most recently used first). */
export async function fillByCommand(core: Core, api: WebExt, fills?: FillRecords): Promise<FillResult> {
  const tab = await activeTab(api);
  if (tab === undefined || !tab.https || core.client.status().lock !== "unlocked") return result("noPage");
  const found = await candidates(core, tab.origin);
  const first = found.hits[0];
  if (first === undefined) return result("needsConfirm");
  return fillItem(core, api, first, "none", fills);
}
