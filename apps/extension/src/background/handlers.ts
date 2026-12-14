// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// One handler per request of shared/protocol.ts. A handler runs only after
// the router checked the sender and the parameters. Handlers call the
// client and shape its answers for the pages (sigils rendered here, so a
// page needs one round trip).

import type { ItemSummary, Status } from "../shared/core";
import type { AppState, Kind, PageInfo, Params, PopupData, Result, ShownItem } from "../shared/protocol";
import type { WebExt } from "../shared/webext";
import { parseOrigin, type Core } from "./core";
import type { Sender } from "./senders";
import { fillItem } from "./fill";

export type Handlers = { readonly [K in Kind]: (params: Params<K>, sender: Sender) => Promise<Result<K>> };

/** Popup "Zuletzt benutzt": how many entries beyond the page's own. */
const RECENT = 8;
/** When this background (service worker or event page) started. */
const STARTED = Date.now();
/** Sigil size the pages get; SVG scales, 32 is the popup row (09 §5). */
const SIGIL_SIZE = 32;

export interface Context {
  core: Core;
  api: WebExt;
  /** Called after anything that may change the status. */
  changed: (status: Status) => void;
  /** Demo switch: the page the popup shows when the active tab is no web page. */
  demoPage: { url: string | null };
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
        unlock: s.lock === "locked" ? await c().unlockMethods() : undefined,
        homeSeal: s.lock === "noAccount" ? undefined : c().homeSeal(96, true),
        demo: true,
        since: STARTED,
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
      await ctx.core.noteLock(false);
      return status(s);
    },
    "popup.open": async () => {
      const s = c().status();
      const page = await pageInfo();
      const data: PopupData = { status: s, page, hits: [], related: [], recent: [] };
      if (s.lock !== "unlocked") return data;
      const seen = new Set<string>();
      if (page !== undefined) {
        const found = await c().autofillCandidates({ kind: "web", origin: parseOrigin(page.origin), url: undefined });
        data.hits = found.hits.map((x) => shown(x.item));
        data.related = found.related.map((x) => shown(x.item));
        for (const x of [...found.hits, ...found.related]) seen.add(x.item.id);
        const known = [...found.hits, ...found.related].find((x) => x.item.sigil.kind === "web");
        if (known !== undefined) page.registrable = known.item.sigil.key;
      }
      const recent = await c().vaultList({ view: "all", sort: "lastUsed", tag: undefined, template: undefined });
      data.recent = recent.filter((x) => !seen.has(x.id)).slice(0, RECENT).map(shown);
      return data;
    },
    "vault.list": async ({ filter }) => (await c().vaultList(filter)).map(shown),
    "vault.search": async ({ query }) => (await c().vaultSearch(query)).map(shown),
    "vault.get": async ({ id }) => {
      const item = await c().vaultGet(id);
      return { item, sigilSvg: sigil(item.summary.sigil.kind, item.summary.sigil.key) };
    },
    "vault.reveal": async ({ handle }) => c().vaultReveal(handle),
    "vault.tags": async () => c().vaultTags(),
    "vault.history": async ({ id }) => c().vaultHistory(id),
    "vault.favorite": async ({ id, favorite }) => {
      await c().vaultSetFavorite(id, favorite);
      return null;
    },
    "totp.code": async ({ id }) => c().totpCode(id),
    "devices.list": async () => c().devicesList(),
    "devices.revoke": async ({ id, wasUnlocked, password }) => c().devicesRevoke(id, wasUnlocked, { kind: "password", value: password }),
    "settings.get": async () => c().settingsGet(),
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
    "demo.reset": async ({ scenario, extraItems }) => {
      await ctx.core.reset(scenario, extraItems);
      sigils.clear();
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
  };
}
