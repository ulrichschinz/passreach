// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Basic fill (E-05, sprint cut): the background side. It decides whether
// an item may be filled into the active tab (spec/protocol.md §13, SCR-02),
// injects the content script into the tab's top frame only, and hands it
// the values. Secrets are revealed only here, only after the checks, and
// never logged.
//
// Rules applied:
// - The page is the one the popup named (page.ts): an answer given for one
//   site is never applied to another one the tab went to since (ADR 0715).
// - Match: fill at once. Related: only with the popup's "related"
//   confirmation. Unrelated, and every plain-http page: only with the
//   "unrelated" one (the popup's warning). `http` never matches an `https`
//   item; the client's matching already guarantees that.
// - Frames: the top frame's script also fills open shadow roots and
//   visible same-origin iframes (detect.ts). A cross-origin login frame is
//   only reported (`needsFrame`, naming its origin). It is filled only
//   after the popup's question, which compares the item with the frame, not
//   with the page around it; only a direct subframe of exactly that origin
//   gets the values.
// - A form that submits elsewhere is refused, except to an https host of
//   the same registrable domain (ADR 0205, ADR 0716). A sandboxed document
//   is refused. Forms that may want a new password are asked about.
// - The fill record (SCR-03 item 2 (a)): a later submission of exactly
//   the filled values raises no save badge (saving.ts, FillRecords).

import type { FieldCommand, FieldRole, FillConfirm, FillCommand, FillReport, FillResult, GenerateFillResult, NewPasswordCommand, NewPasswordReport, PageRef, PageRelation } from "../shared/protocol";
import { PROTOCOL_VERSION } from "../shared/protocol";
import type { FieldView, PasswordOptions } from "../shared/core";
import type { WebExt } from "../shared/webext";
import { parseOrigin, registrableDomain, type Core } from "./core";
import { activeTab, isPage, type ActivePage, type TabPage } from "./page";
import { newLoginDraft, type FillRecords } from "./saving";
import { CARRY_MS } from "../shared/limits";

/** The client's site for a page: with the whole address, which `prefix` and `regex` items match on. */
export function siteOf(page: Pick<ActivePage, "origin" | "url">) {
  return { kind: "web" as const, origin: parseOrigin(page.origin), url: page.url };
}

/**
 * How item `id` relates to the page, or to its frame of `frameOrigin`: the
 * confirmation filling needs and the names the question must show. For a
 * frame the item is compared with the frame (spec/protocol.md §13: "the
 * frame origin"); a plain-http page around it still needs its warning.
 */
export async function relationTo(core: Core, page: ActivePage, id: string, frameOrigin?: string): Promise<PageRelation> {
  const site = frameOrigin === undefined ? siteOf(page) : { kind: "web" as const, origin: parseOrigin(frameOrigin), url: undefined };
  const c = await core.client.autofillClassify(site, id);
  const insecure = !page.https;
  const match = c.level === "hit";
  const confirm: FillConfirm = insecure || c.level === "unrelated" ? "unrelated" : c.level === "related" ? "related" : "none";
  if (c.reason === "otherPath" && c.matchedUri !== undefined) {
    // Same origin, another page of it (modes `prefix`, `regex`): the origins alone would look the same.
    const shownPath = frameOrigin ?? page.url.replace(/[?#].*$/, "");
    return { confirm, match, insecure, current: shownPath.slice(0, MAX_SHOWN), saved: c.matchedUri.slice(0, MAX_SHOWN) };
  }
  return { confirm, match, insecure, current: c.current, ...(c.saved === undefined ? {} : { saved: c.saved }) };
}

/** The longest address a question shows. */
const MAX_SHOWN = 200;

/** Whether a form on `own` may submit to `target` without a question: https on both sides, one registrable domain (ADR 0205). */
export function sameSite(own: string, target: string): boolean {
  try {
    const a = new URL(own);
    const b = new URL(target);
    if (a.protocol !== "https:" || b.protocol !== "https:") return false;
    const site = registrableDomain(a.hostname);
    return site !== undefined && site === registrableDomain(b.hostname);
  } catch {
    return false;
  }
}

/**
 * Sends a command to one frame. A form that submits to other hosts is
 * reported back instead of filled; when all of them belong to the page's
 * own site, which only the background can tell (Public Suffix List), the
 * command goes out again with these targets allowed.
 */
async function command(api: WebExt, tabId: number, frameId: number, origin: string, message: FillCommand | FieldCommand | NewPasswordCommand): Promise<unknown> {
  const reply = await api.tabs.sendMessage(tabId, message, { frameId });
  const targets = blockedOf(reply);
  if (targets.length === 0 || !targets.every((t) => sameSite(origin, t))) return reply;
  return api.tabs.sendMessage(tabId, { ...message, targets }, { frameId });
}

function blockedOf(reply: unknown): string[] {
  const blocked = (reply as { blocked?: unknown } | undefined | null)?.blocked;
  return Array.isArray(blocked) ? blocked.map(String) : [];
}

/** The direct subframes of the page with exactly this origin (a sandboxed one has none). */
async function framesOf(api: WebExt, tabId: number, origin: string): Promise<number[]> {
  const found = await api.scripting?.executeScript({
    target: { tabId, allFrames: true },
    func: () => (window !== window.top && window.parent === window.top && window.origin === location.origin ? location.origin : ""),
  });
  return (found ?? []).filter((f) => f.result === origin).map((f) => f.frameId);
}

const NOTHING = { username: false, password: false };
const result = (outcome: FillResult["outcome"], r: FillReport = NOTHING, frameOrigin?: string): FillResult => ({ outcome, username: r.username, password: r.password, ...(frameOrigin === undefined ? {} : { frameOrigin }) });

async function reveal(core: Core, field: FieldView | undefined): Promise<string | undefined> {
  if (field === undefined) return undefined;
  if (field.value.kind === "plain") return field.value.value;
  if (field.value.kind === "hidden") return core.client.vaultReveal(field.value.handle);
  return undefined;
}

const RANK: Record<FillConfirm, number> = { none: 0, related: 1, unrelated: 2 };

/**
 * Multi-step logins (E-05): after a fill that wrote only part of a login
 * (the username step, or the password step of an item with a one-time
 * code), the item is carried for this tab and origin for two minutes, with
 * the confirmation the user gave. The next step (keyboard shortcut or the
 * popup's first row) fills the same item. Only ids and levels are kept,
 * never values; locking forgets them with the worker.
 */
interface Carried { origin: string; id: string; confirm: FillConfirm; until: number }
const carried = new Map<number, Carried>();

/** The item carried from the previous step of a login in this tab, if still valid for this origin. */
export function carriedItem(tabId: number, origin: string, now = Date.now()): Carried | undefined {
  const c = carried.get(tabId);
  if (c === undefined) return undefined;
  if (c.until < now || c.origin !== origin) {
    carried.delete(tabId);
    return undefined;
  }
  return c;
}

export interface FillAsk {
  id: string;
  /** What the user confirmed. */
  confirm: FillConfirm;
  /** The page the user saw when confirming. */
  page: PageRef;
  /** The cross-origin login frame the user confirmed by name. */
  frameOrigin?: string;
  /** The user confirmed a form that may want a new password. */
  anyForm?: boolean;
}

/** Fills an item into the active tab if it still shows the page asked about and `confirm` covers the item's level there. */
export async function fillItem(core: Core, api: WebExt, ask: FillAsk, fills?: FillRecords): Promise<FillResult> {
  const { id, confirm, frameOrigin } = ask;
  const tab = await activeTab(api);
  if (core.client.status().lock !== "unlocked") return result("noPage");
  // Without the host permission a page of another origin is not even
  // visible (activeTab ends with the navigation): changed as well.
  if (tab === undefined) return result(ask.page.tabId === null ? "noPage" : "pageChanged");
  if (!isPage(tab, ask.page)) return result("pageChanged");
  // Never into plain http below https, whatever was confirmed.
  if (frameOrigin !== undefined && tab.https && !frameOrigin.startsWith("https:")) return result("refused");
  const need = (await relationTo(core, tab, id, frameOrigin)).confirm;
  if (RANK[confirm] < RANK[need]) return result("needsConfirm");

  const item = await core.client.vaultGet(id);
  const username = await reveal(core, item.fields.find((f) => f.kind === "username") ?? item.fields.find((f) => f.kind === "email"));
  const password = await reveal(core, item.fields.find((f) => f.kind === "password"));
  if ((username ?? "") === "" && (password ?? "") === "") return result("noSecret");

  if (api.scripting === undefined) return result("noForm");
  let frames = [0];
  try {
    if (frameOrigin !== undefined) frames = await framesOf(api, tab.tabId, frameOrigin);
    if (frames.length === 0) return result("noForm");
    await api.scripting.executeScript({ target: { tabId: tab.tabId, frameIds: frames }, files: frameOrigin === undefined ? ["fill.js", "capture.js"] : ["fill.js"] });
  } catch {
    // No permission for this tab (activeTab not granted) or a page the
    // browser protects: nothing filled.
    return result("noForm");
  }
  // An item with a TOTP also carries its current code: on the code step
  // after the login (no password field, a one-time-code field) the same
  // fill puts the code there. Computed only now, after the checks above.
  let otp: string | undefined;
  if (frameOrigin === undefined && item.fields.some((f) => f.kind === "totp")) {
    try {
      otp = (await core.client.totpCode(id)).code;
    } catch {
      otp = undefined;
    }
  }
  const message: FillCommand = {
    v: PROTOCOL_VERSION, kind: "fill.do", origin: tab.origin, username, password,
    ...(otp === undefined ? {} : { otp }),
    ...(frameOrigin === undefined ? {} : { frame: frameOrigin }),
    ...(ask.anyForm === true ? { anyForm: true } : {}),
  };
  let r: Partial<FillReport> | undefined;
  try {
    // The top frame, or the confirmed frame; with several frames of that origin the first that has a login form.
    for (const frameId of frames) {
      r = (await command(api, tab.tabId, frameId, frameOrigin ?? tab.origin, message)) as Partial<FillReport> | undefined;
      if (r?.username === true || r?.password === true || r?.unsure === true || blockedOf(r).length > 0) break;
    }
  } catch {
    return result("noForm");
  }
  const report: FillReport = { username: r?.username === true, password: r?.password === true, ...(r?.otp === true ? { otp: true } : {}) };
  const wrote = report.username || report.password || report.otp === true;
  if (report.password && frameOrigin === undefined) await fills?.note(tab.tabId, tab.origin, report.username ? username : undefined, password);
  if (!wrote) {
    // The form would post to another site (ADR 0692), or the document has no origin of its own.
    if (blockedOf(r).length > 0 || r?.opaque === true) return result("refused");
    if (r?.unsure === true) return result("needsForm", NOTHING, frameOrigin);
    if (r?.destructive === true) return result("destructive");
    // No login fields in the page itself, but a visible frame of another
    // origin: the popup asks, naming that host, before anything goes there.
    const seen = Array.isArray(r?.frames) ? r.frames.filter((f): f is string => typeof f === "string") : [];
    return seen[0] === undefined ? result("noForm") : result("needsFrame", NOTHING, seen[0]);
  }
  // Part of a login written and more to come: carry the item to the next step.
  const partial = (report.username && !report.password && (password ?? "") !== "") || (report.password && otp !== undefined && report.otp !== true);
  if (frameOrigin === undefined && partial) carried.set(tab.tabId, { origin: tab.origin, id, confirm, until: Date.now() + CARRY_MS });
  else if (report.password || report.otp === true) carried.delete(tab.tabId);
  return result("filled", report);
}

/** The page's first Match (most recently used first). */
async function firstHit(core: Core, tab: TabPage): Promise<string | undefined> {
  return (await core.client.autofillCandidates(siteOf(tab))).hits[0]?.item.id;
}

/** The keyboard command: fills the page's first Match. */
export async function fillByCommand(core: Core, api: WebExt, fills?: FillRecords): Promise<FillResult> {
  const tab = await activeTab(api);
  if (tab === undefined || !tab.https || core.client.status().lock !== "unlocked") return result("noPage");
  // The next step of a login started in this tab: the same item, with the
  // confirmation given at the first step (same origin only).
  const carry = carriedItem(tab.tabId, tab.origin);
  const id = carry?.id ?? (await firstHit(core, tab));
  if (id === undefined) return result("needsConfirm");
  return fillItem(core, api, { id, confirm: carry?.confirm ?? "none", page: tab }, fills);
}

/** Plain http is acceptable for a new login only on this machine (development, local services). */
function localHttp(origin: string): boolean {
  const host = new URL(origin).hostname;
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
}

/**
 * "Generate and save" (07 §4.4): a password from the client's generator
 * is filled into the active tab's new-password fields and saved at once
 * as a new login for the tab's origin, so nothing is lost if the sign-up
 * fails. Runs only after the user's click in the popup, only unlocked,
 * only for https pages (or http on this machine), top frame only. The
 * filled values are noted so the submission raises no save badge.
 */
export async function generateAndFill(core: Core, api: WebExt, seen: PageRef, options: PasswordOptions, labels: { username: string; password: string }, fills?: FillRecords): Promise<GenerateFillResult> {
  const tab = await activeTab(api);
  if (tab === undefined || core.client.status().lock !== "unlocked") return { outcome: "noPage" };
  if (!isPage(tab, seen)) return { outcome: "pageChanged" };
  if (!tab.https && !localHttp(tab.origin)) return { outcome: "noPage" };
  if (api.scripting === undefined) return { outcome: "noForm" };
  try {
    await api.scripting.executeScript({ target: { tabId: tab.tabId, frameIds: [0] }, files: ["fill.js", "capture.js"] });
  } catch {
    return { outcome: "noForm" };
  }
  const password = await core.client.generatorPassword(options);
  const message: NewPasswordCommand = { v: PROTOCOL_VERSION, kind: "fill.newPassword", origin: tab.origin, password };
  let reply: unknown;
  try {
    reply = await command(api, tab.tabId, 0, tab.origin, message);
  } catch {
    return { outcome: "noForm" };
  }
  const r = reply as Partial<NewPasswordReport> | undefined;
  const host = new URL(tab.origin).hostname;
  if (blockedOf(r).length > 0) return { outcome: "blocked", host };
  if (typeof r?.filled !== "number" || r.filled < 1) return { outcome: "noForm", host };
  const username = typeof r.username === "string" && r.username !== "" && r.username.length <= 512 ? r.username : undefined;
  await fills?.note(tab.tabId, tab.origin, username, password);
  try {
    const item = await core.client.vaultCreate(newLoginDraft(tab.origin, username, password, labels));
    return { outcome: "saved", itemId: item.summary.id, host, ...(username === undefined ? {} : { username }) };
  } catch {
    return { outcome: "notSaved", host };
  }
}

/** What a field command did (context menu, keyboard): nothing is said in the page. */
export type FieldOutcome = "filled" | "noField" | "noItem" | "noValue" | "noPage" | "locked";

/** Injects the scripts into the top frame and sends one field command. */
async function sendField(api: WebExt, tabId: number, message: FieldCommand): Promise<boolean> {
  if (api.scripting === undefined) return false;
  try {
    await api.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["fill.js", "capture.js"] });
    const reply = (await command(api, tabId, 0, message.origin, message)) as { filled?: unknown } | undefined;
    return reply?.filled === true;
  } catch {
    return false;
  }
}

/**
 * One value of the page's login into the focused field (E-05: context
 * menu "Fill username / password / one-time code", keyboard commands).
 * Only a Match (or the item carried from the previous step in this tab):
 * Related and Unrelated need the popup's confirmation, as with the
 * shortcut. https pages only.
 */
export async function fillField(core: Core, api: WebExt, role: FieldRole, fills?: FillRecords): Promise<FieldOutcome> {
  const tab = await activeTab(api);
  if (tab === undefined || !tab.https) return "noPage";
  if (core.client.status().lock !== "unlocked") return "locked";
  const carry = carriedItem(tab.tabId, tab.origin);
  // The carried item keeps the level confirmed at its first step; otherwise a Match.
  const id = carry?.id ?? (await firstHit(core, tab));
  if (id === undefined) return "noItem";
  let value: string | undefined;
  if (role === "otp") {
    try {
      value = (await core.client.totpCode(id)).code;
    } catch {
      value = undefined;
    }
  } else {
    const item = await core.client.vaultGet(id);
    const field = role === "password" ? item.fields.find((f) => f.kind === "password") : (item.fields.find((f) => f.kind === "username") ?? item.fields.find((f) => f.kind === "email"));
    value = await reveal(core, field);
  }
  if (value === undefined || value === "") return "noValue";
  const ok = await sendField(api, tab.tabId, { v: PROTOCOL_VERSION, kind: "fill.field", origin: tab.origin, role, value });
  if (!ok) return "noField";
  if (role === "password") await fills?.note(tab.tabId, tab.origin, undefined, value);
  return "filled";
}

/** The generator's settings for a password made into a page field (the popup generator's defaults). */
export const FIELD_PASSWORD = { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, easyToType: false } as const;

/**
 * A new password into the focused password field and the form's empty
 * repeat field (E-05: context menu "Generate password into field"). Not
 * saved here: the capture script injected with it notices the submission
 * and the save offer (E-06) keeps it. https pages only, unlocked only.
 */
export async function generateIntoField(core: Core, api: WebExt): Promise<FieldOutcome> {
  const tab = await activeTab(api);
  if (tab === undefined || !tab.https) return "noPage";
  if (core.client.status().lock !== "unlocked") return "locked";
  const value = await core.client.generatorPassword({ ...FIELD_PASSWORD });
  const ok = await sendField(api, tab.tabId, { v: PROTOCOL_VERSION, kind: "fill.field", origin: tab.origin, role: "password", value, repeat: true });
  return ok ? "filled" : "noField";
}
