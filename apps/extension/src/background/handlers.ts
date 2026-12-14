// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// One handler per request of shared/protocol.ts. A handler runs only after
// the router checked the sender and the parameters. Handlers call the
// client and shape its answers for the pages (sigils rendered here, so a
// page needs one round trip).

import type { Candidate, ItemSummary, ItemView, Settings, Status } from "../shared/core";
import type { AppState, ExtMode, ItemDetail, Kind, PageInfo, Params, PopupData, Result, SaveOffer, ShownItem } from "../shared/protocol";
import type { WebExt } from "../shared/webext";
import { normaliseServerUrl, parseOrigin, readServerUrl, SERVER_KEY, type Core } from "./core";
import type { Sender } from "./senders";
import { fillItem } from "./fill";

export type Handlers = { readonly [K in Kind]: (params: Params<K>, sender: Sender) => Promise<Result<K>> };

/** Popup list below the page's own entries: every item by last use (sprint: "all items"), capped. */
const RECENT = 500;
/** When this background (service worker or event page) started. */
const STARTED = Date.now();
/** Sigil size the pages get; SVG scales, 32 is the popup row (09 §5). */
const SIGIL_SIZE = 32;
/** 07 §4.3: the background holds a captured login at most 5 minutes. */
export const CAPTURE_MS = 5 * 60 * 1000;
const MODE_KEY = "mode";

/** A submitted login as the content script reports it (E-05; in E-00 the demo switch). */
export interface Capture {
  origin: string;
  username: string;
  password: string;
  /** Dropped after this time (ms since 1970). */
  until: number;
}

export interface Context {
  core: Core;
  api: WebExt;
  /** Called after anything that may change the status. */
  changed: (status: Status) => void;
  /** Demo switch: the page the popup shows when the active tab is no web page. */
  demoPage: { url: string | null };
  /** The submitted login waiting for the popup, if any (memory only, never stored). */
  capture: { value: Capture | undefined };
  /** Why the vault locked on its own (set by the key hold, cleared at unlock). */
  lockedBy?: { value: "idle" | "system" | "restart" | undefined };
  /** Called when a save card appears or goes (the toolbar badge). */
  saveChanged: () => void;
  /** The browser this background runs in. */
  browser: "chromium" | "firefox";
}

/**
 * The client's answer, or `fallback` when the client does not support the
 * call yet (the sprint version of the real client answers `Unsupported`
 * for PIN, autofill, pending saves, settings and more). Other errors pass.
 */
async function orUnsupported<T>(call: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await call();
  } catch (e) {
    if (typeof e === "object" && e !== null && (e as { errorCode?: unknown }).errorCode === "Unsupported") return fallback;
    throw e;
  }
}

/** Settings the real client cannot give yet (its defaults, `Settings` docs). */
const DEFAULT_SETTINGS: Settings = { lockTimeoutSecs: 900, timeoutAction: "lock", clipboardClearSecs: 30, equivalentDomains: [], neverSaveHosts: [], defaultMatchMode: "host", serverUrls: [] };

/** A parameter the background refuses (the router answers `invalid`). */
function invalid(field: string): Error {
  const e = new Error(`invalid ${field}`);
  (e as Error & { code: string }).code = "invalid";
  return e;
}

/**
 * Stand-in for the client's autofill candidates while it has none (sprint
 * real client): items whose host is the page's host are hits, items on the
 * same last-two-labels domain are related. Shown only, never filled.
 */
function hostMatches(page: PageInfo, items: readonly ItemSummary[]): { hits: Candidate[]; related: Candidate[] } {
  const hits: Candidate[] = [];
  const related: Candidate[] = [];
  const reg = page.host.split(".").slice(-2).join(".");
  for (const item of items) {
    const h = item.host?.toLowerCase();
    if (h === undefined) continue;
    if (h === page.host) hits.push({ item, level: "hit", matchedUri: h });
    else if (h === reg || h.endsWith(`.${reg}`)) related.push({ item, level: "related", matchedUri: h });
  }
  return { hits, related };
}

export function createHandlers(ctx: Context): Handlers {
  const c = () => ctx.core.client;
  const sigils = new Map<string, string>();
  const sigil = (kind: ItemSummary["sigil"]["kind"], key: string): string => {
    const k = `${kind}\u0000${key}`;
    let svg = sigils.get(k);
    if (svg === undefined) {
      svg = c().sigil(kind, key, SIGIL_SIZE);
      sigils.set(k, svg);
    }
    return svg;
  };
  const shown = (s: ItemSummary): ShownItem => ({ ...s, sigilSvg: sigil(s.sigil.kind, s.sigil.key) });
  const detail = (item: ItemView): ItemDetail => ({ item, sigilSvg: sigil(item.summary.sigil.kind, item.summary.sigil.key) });
  /** The capture, unless it has expired; an expired one is dropped. */
  const capture = (): Capture | undefined => {
    const c = ctx.capture.value;
    if (c !== undefined && Date.now() > c.until) {
      ctx.capture.value = undefined;
      ctx.saveChanged();
      return undefined;
    }
    return c;
  };
  const readMode = async (): Promise<ExtMode | undefined> => {
    const v = (await ctx.api.storage.local.get(MODE_KEY))[MODE_KEY];
    return v === "comfort" || v === "strict" ? v : undefined;
  };

  /**
   * The save card for this page (07 §4.3): the capture is handed to the
   * client only now, when the user opened the popup; the client decides
   * between save, update and "already saved" and keeps the question.
   */
  async function saveOffer(page: PageInfo, hits: readonly ShownItem[]): Promise<SaveOffer | undefined> {
    const held = capture();
    if (held !== undefined && held.origin === page.origin) {
      ctx.capture.value = undefined;
      const offer = await c().pendingSaveOffer({ origin: parseOrigin(held.origin), username: held.username, password: held.password });
      ctx.saveChanged();
      if (offer === undefined) {
        const same = hits.find((h) => h.subtitle === held.username) ?? hits[0];
        if (same !== undefined) return { kind: "already", item: same };
      }
    }
    const here = parseOrigin(page.origin);
    const pending = (await c().pendingSaveList()).find((p) => p.origin.scheme === here.scheme && p.origin.host === here.host && p.origin.port === here.port);
    if (pending === undefined) return undefined;
    if (pending.kind.kind === "new") return { kind: "save", id: pending.id, username: pending.username };
    const itemId = pending.kind.itemId;
    const item = hits.find((h) => h.id === itemId) ?? shown((await c().vaultGet(itemId)).summary);
    return { kind: "update", id: pending.id, username: pending.username, item };
  }
  const status = (s: Status): Status => {
    ctx.changed(s);
    return s;
  };

  async function pageInfo(): Promise<PageInfo | undefined> {
    const [tab] = await ctx.api.tabs.query({ active: true, lastFocusedWindow: true });
    let url = tab?.url;
    if (url === undefined || !/^https?:/.test(url)) url = ctx.demoPage.url ?? undefined;
    if (url === undefined) return undefined;
    try {
      const u = new URL(url);
      const origin = parseOrigin(u.origin);
      const registrable = origin.host.split(".").slice(-2).join(".");
      return { origin: u.origin, host: origin.host, registrable, sigilSvg: sigil("web", origin.host) };
    } catch {
      return undefined;
    }
  }

  return {
    "app.state": async () => {
      const s = c().status();
      const state: AppState = {
        status: s,
        unlock: s.lock === "locked" ? await orUnsupported(() => c().unlockMethods(), { pin: false, platformKey: false }) : undefined,
        homeSeal: s.lock === "noAccount" ? undefined : c().homeSeal(96, true),
        demo: ctx.core.demo,
        since: STARTED,
        mode: await readMode(),
        ...(s.lock === "locked" && ctx.lockedBy?.value !== undefined ? { lockedBy: ctx.lockedBy.value } : {}),
        saveWaiting: capture() !== undefined || (s.lock === "unlocked" && (await orUnsupported(() => c().pendingSaveList(), [])).length > 0),
      };
      return state;
    },
    "lock.password": async ({ password }) => {
      const s = await c().unlockWithPassword(password);
      await ctx.core.noteLock(true);
      await ctx.core.ensureExtras();
      return status(s);
    },
    "lock.pin": async ({ pin }) => {
      const s = await c().unlockWithPin(pin);
      await ctx.core.noteLock(true);
      await ctx.core.ensureExtras();
      return status(s);
    },
    "lock.lock": async () => {
      const s = await c().lock();
      ctx.capture.value = undefined;
      await ctx.core.noteLock(false);
      return status(s);
    },
    "popup.open": async () => {
      const s = c().status();
      const page = await pageInfo();
      const data: PopupData = { status: s, page, hits: [], related: [], recent: [], save: undefined };
      if (s.lock !== "unlocked") return data;
      const seen = new Set<string>();
      if (page !== undefined) {
        const found = await orUnsupported(() => c().autofillCandidates({ kind: "web", origin: parseOrigin(page.origin), url: undefined }), undefined).then(
          async (f) => f ?? hostMatches(page, await c().vaultList({ view: "all", sort: "lastUsed", tag: undefined, template: undefined })),
        );
        data.hits = found.hits.map((x) => shown(x.item));
        data.related = found.related.map((x) => shown(x.item));
        for (const x of [...found.hits, ...found.related]) seen.add(x.item.id);
        const known = [...found.hits, ...found.related].find((x) => x.item.sigil.kind === "web");
        if (known !== undefined) page.registrable = known.item.sigil.key;
        data.save = await orUnsupported(() => saveOffer(page, data.hits), undefined);
      }
      const recent = await c().vaultList({ view: "all", sort: "lastUsed", tag: undefined, template: undefined });
      data.recent = recent.filter((x) => !seen.has(x.id)).slice(0, RECENT).map(shown);
      return data;
    },
    "vault.list": async ({ filter }) => (await c().vaultList(filter)).map(shown),
    "vault.search": async ({ query, filter }) => {
      const found = await c().vaultSearch(query);
      if (filter === null) return found.map(shown);
      // The search keeps to the view and tag the user chose (09 §6.3).
      const within = new Set((await c().vaultList(filter)).map((x) => x.id));
      return found.filter((x) => within.has(x.id)).map(shown);
    },
    "vault.tagged": async ({ prefix }) => {
      const p = prefix.toLowerCase();
      const tags = (await c().vaultTags()).filter((x) => x.tag.toLowerCase().startsWith(p)).map((x) => x.tag);
      const seen = new Set<string>();
      const out: ShownItem[] = [];
      for (const tag of tags) {
        for (const item of await c().vaultList({ view: "all", sort: "name", tag, template: undefined })) {
          if (seen.has(item.id)) continue;
          seen.add(item.id);
          out.push(shown(item));
        }
      }
      return out;
    },
    "vault.get": async ({ id }) => detail(await c().vaultGet(id)),
    "vault.create": async ({ draft }) => detail(await c().vaultCreate(draft)),
    "vault.update": async ({ id, revision, draft }) => detail(await c().vaultUpdate(id, revision, draft)),
    "vault.restoreRevision": async ({ id, revision }) => detail(await c().vaultRestoreRevision(id, revision)),
    "vault.reveal": async ({ handle }) => c().vaultReveal(handle),
    "vault.tags": async () => c().vaultTags(),
    "vault.history": async ({ id }) => c().vaultHistory(id),
    "vault.favorite": async ({ id, favorite }) => {
      await c().vaultSetFavorite(id, favorite);
      return null;
    },
    "totp.code": async ({ id }) => c().totpCode(id),
    "devices.list": async () => {
      // The fake's sample names this device "Firefox on this computer" in
      // every browser; a real device is named at setup (ADR 0603).
      const list = await c().devicesList();
      const own = list.find((d) => d.thisDevice);
      const name = ctx.browser === "firefox" ? "Firefox" : "Chromium";
      if (own !== undefined && own.name !== name) {
        // The real client has no rename yet: it keeps the name the chain
        // signed at pairing or setup (F-pairing).
        const renamed = await orUnsupported(async () => {
          await c().devicesRenameThisDevice(name);
          return true;
        }, false);
        if (renamed) own.name = name;
      }
      if (own !== undefined) own.platform = ctx.browser;
      return list;
    },
    "devices.revoke": async ({ id, wasUnlocked, password }) => {
      const outcome = await c().devicesRevoke(id, wasUnlocked, { kind: "password", value: password });
      return { ...outcome, changePasswords: outcome.changePasswords.map(shown) };
    },
    "devices.rotation": async () => (await c().rotationState()) ?? null,
    "recovery.create": async ({ password }) => c().createRecoveryCode({ kind: "password", value: password }),
    "recovery.remove": async ({ password }) => {
      await c().removeRecoveryCode({ kind: "password", value: password });
      return null;
    },
    "transfer.import": async ({ kind, text, password }) =>
      c().importFile(kind, new TextEncoder().encode(text), password === "" ? undefined : password, undefined),
    "transfer.export": async ({ password }) => {
      const file = await c().exportFile(password);
      let bin = "";
      for (const b of file) bin += String.fromCharCode(b);
      return btoa(bin);
    },
    "settings.get": async () => orUnsupported(() => c().settingsGet(), { ...DEFAULT_SETTINGS, serverUrls: c().status().account?.serverUrls ?? [] }),
    "settings.set": async ({ settings }) => c().settingsSet(settings),
    "health.report": async () => {
      const r = await c().healthReport();
      return {
        score: r.score,
        checked: r.checked,
        weak: r.weak.map(shown),
        reused: r.reused.map((g) => g.map(shown)),
        old: r.old.map(shown),
        noSecondFactor: r.noSecondFactor.map(shown),
      };
    },
    "diag.check": async () => {
      const url = c().status().account?.serverUrls[0] ?? "";
      return c().diagnosticsCheckServer(url);
    },
    "sync.state": async () => c().syncState(),
    "sync.now": async () => {
      const r = await c().syncNow();
      status(c().status());
      return r;
    },
    "setup.invite": async ({ link }) => {
      const info = await c().inspectInvite(link);
      // The server's sigil (09 §6.5), from the host of its first address.
      const host = info.serverUrls[0] === undefined ? "" : new URL(info.serverUrls[0]).hostname;
      return { ...info, sigilSvg: sigil("web", host) };
    },
    "setup.create": async ({ link, password }) => {
      const browser = navigator.userAgent.includes("Firefox/") ? "firefox" : "chromium";
      const kit = await c().createAccount(link, password, { name: browser === "firefox" ? "Firefox" : "Chromium", platform: browser });
      await ctx.core.noteAccount();
      status(c().status());
      return kit;
    },
    "setup.kitStored": async () => {
      await c().confirmKitStored();
      return null;
    },
    "gen.password": async ({ options }) => c().generatorPassword(options),
    "gen.passphrase": async ({ options }) => c().generatorPassphrase(options),
    "setup.suggest": async () => c().generatorPassphrase({ words: 5, separator: "-", capitalize: false, includeNumber: true }),
    "mode.set": async ({ mode }) => {
      await ctx.api.storage.local.set({ [MODE_KEY]: mode });
      return null;
    },
    "server.get": async () => (await readServerUrl(ctx.api)) ?? null,
    "server.set": async ({ serverUrl }) => {
      const url = normaliseServerUrl(serverUrl);
      if (url === undefined) throw invalid("serverUrl");
      await ctx.api.storage.local.set({ [SERVER_KEY]: url });
      return url;
    },
    "account.login": async ({ serverUrl, secret, password }) => {
      const kitLink = secret.trim().startsWith("passreach:kit?");
      const url = serverUrl.trim() === "" && kitLink ? undefined : normaliseServerUrl(serverUrl);
      if (url === undefined && !kitLink) throw invalid("serverUrl");
      if (url !== undefined && url !== (await readServerUrl(ctx.api))) {
        await ctx.api.storage.local.set({ [SERVER_KEY]: url });
        // The real client is made for one server: a new address needs a new
        // client (only possible without an account on this device).
        if (!ctx.core.demo && c().status().lock === "noAccount") {
          await ctx.core.reset("noAccount", 0);
          sigils.clear();
        }
      }
      // The kit link as it is, or the Account Secret Key without spaces
      // (its text form is 13 groups of 4, `spec/protocol.md` §9.3).
      const kit = kitLink ? secret.trim() : secret.replace(/\s+/g, "").toUpperCase();
      const browser = ctx.browser;
      const s = await c().loginWithEmergencyKit(kit, password, { name: browser === "firefox" ? "Firefox" : "Chromium", platform: browser });
      await ctx.core.noteAccount();
      return status(s);
    },
    "save.answer": async ({ id, answer }) => {
      if (answer === "save") await c().pendingSaveAccept(id);
      else if (answer === "never") await c().pendingSaveNeverForSite(id);
      else await c().pendingSaveDismiss(id);
      ctx.saveChanged();
      return null;
    },
    "demo.reset": async ({ scenario, extraItems }) => {
      await ctx.core.reset(scenario, extraItems);
      sigils.clear();
      ctx.capture.value = undefined;
      return status(c().status());
    },
    "demo.trust": ({ trust }) => {
      c().fakeSetTrust(trust);
      return Promise.resolve(status(c().status()));
    },
    "demo.connection": ({ connection }) => {
      c().fakeSetConnection(connection);
      return Promise.resolve(status(c().status()));
    },
    "fill.item": async ({ id, confirm }) => fillItem(ctx.core, ctx.api, id, confirm),
    "demo.page": ({ url }) => {
      ctx.demoPage.url = url;
      return Promise.resolve(null);
    },
    "demo.capture": ({ url, username, password }) => {
      const origin = new URL(url).origin;
      if (!/^https?:/.test(origin)) return Promise.reject(new Error("not a web page"));
      ctx.capture.value = { origin, username, password, until: Date.now() + CAPTURE_MS };
      ctx.saveChanged();
      return Promise.resolve(null);
    },
  };
}
