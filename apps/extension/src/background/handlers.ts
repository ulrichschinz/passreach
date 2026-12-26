// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// One handler per request of shared/protocol.ts. A handler runs only after
// the router checked the sender and the parameters. Handlers call the
// client and shape its answers for the pages (sigils rendered here, so a
// page needs one round trip).

import type { ItemSummary, ItemView, Settings, Status } from "../shared/core";
import type { AppState, ExtMode, ItemDetail, Kind, PageInfo, OfferSite, Params, PopupData, Result, ReusedLogin, SaveOffer, ShownItem, ShownStatus } from "../shared/protocol";
import type { WebExt } from "../shared/webext";
import { parseOrigin, readServerUrl, registrableDomain, SERVER_KEY, type Core } from "./core";
import type { Sender } from "./senders";
import type { ClipboardClearer } from "./clipboard";
import { fillItem, generateAndFill, relationTo, siteOf } from "./fill";
import { activePage, samePage, type ActivePage } from "./page";
import { syncCapture } from "./capture";
import { passkeyOffer, PASSKEYS_OFF_KEY, syncPasskeyScripts, type Ceremonies } from "../passkeys/ceremony";
import { decide, NEVER_KEY, neverHash, newLoginDraft, passwordDraft, totpDraft, type FillRecords, type Known } from "./saving";
import type { Held, HeldLogins } from "./held";
import { neverRead } from "../shared/damaged";
import { CAPTURE_MS } from "../shared/limits";
import { normaliseServerUrl } from "../shared/origins";

export type Handlers = { readonly [K in Kind]: (params: Params<K>, sender: Sender) => Promise<Result<K>> };

/** Popup list below the page's own entries: every item by last use (sprint: "all items"), capped. */
const RECENT = 500;
/** When this background (service worker or event page) started. */
const STARTED = Date.now();
/** Sigil size the pages get; SVG scales, 32 is the popup row (09 §5). */
const SIGIL_SIZE = 32;
const MODE_KEY = "mode";

export interface Context {
  core: Core;
  api: WebExt;
  /** Called after anything that may change the status. */
  changed: (status: Status) => void;
  /** The status as the pages show it (pushes.ts). */
  shown: (status: Status) => ShownStatus;
  /** Demo switch: the page the popup shows when the active tab is no web page. */
  demoPage: { url: string | null };
  /** Submitted logins that wait for the user's answer (memory only, dropped on lock). */
  held: HeldLogins;
  /** Why the vault locked on its own (set by the key hold, cleared at unlock). */
  lockedBy?: { value: AppState["lockedBy"] };
  /** Called when a save card appears or goes (the toolbar badge). */
  saveChanged: () => void;
  /** The browser this background runs in. */
  browser: "chromium" | "firefox";
  /** What PassReach filled per tab (the no-badge exception). */
  fills: FillRecords;
  /** A username step per tab, carried to the password step (07 §4.3: two-step logins). */
  carried: Map<number, { origin: string; username: string; until: number }>;
  /** Clears the clipboard after a copy (E-03); absent in tests without a browser. */
  clipboard?: ClipboardClearer;
  /** Passkey ceremonies of web pages waiting for the user's choice (E-09). */
  passkeys?: Ceremonies;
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
    if (codeOf(e) === "Unsupported") return fallback;
    throw e;
  }
}

/** The client's error code (`PassReachError`), if it is one. */
function codeOf(e: unknown): unknown {
  return typeof e === "object" && e !== null ? (e as { errorCode?: unknown }).errorCode : undefined;
}

/** Settings the real client cannot give yet (its defaults, `Settings` docs). */
const DEFAULT_SETTINGS: Settings = { lockTimeoutSecs: 900, timeoutAction: "lock", clipboardClearSecs: 30, equivalentDomains: [], neverSaveHosts: [], defaultMatchMode: "host", serverUrls: [] };

/** A parameter the background refuses (the router answers `invalid`). */
function invalid(field: string): Error {
  const e = new Error(`invalid ${field}`);
  (e as Error & { code: string }).code = "invalid";
  return e;
}

export function createHandlers(ctx: Context): Handlers {
  const c = () => ctx.core.client;
  /** The fake's sample calls this device "Firefox on this computer" in every browser; the demo names the real one. */
  const demoName = (name: string): string => (ctx.core.demo && name === "Firefox on this computer" ? (ctx.browser === "firefox" ? "Firefox" : "Chromium") : name);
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
  const readMode = async (): Promise<ExtMode | undefined> => {
    const v = (await ctx.api.storage.local.get(MODE_KEY))[MODE_KEY];
    return v === "comfort" || v === "strict" ? v : undefined;
  };
  /** The last `saveOffer`; the next one waits for it. */
  let offering: Promise<unknown> = Promise.resolve();

  /** The save card and how many more logins wait. */
  interface Offered {
    save: SaveOffer | undefined;
    more: number;
  }

  /**
   * The save card (07 §4.3): a submitted login is compared with the vault
   * only now, when the user opened the popup. One submitted on this page's
   * site comes first, then those of other sites, newest first (ADR 0781).
   */
  function saveOffer(active: ActivePage | undefined, hits: readonly ShownItem[]): Promise<Offered> {
    // One at a time: "already saved" is told once, and a second `popup.open`
    // must not find a login half decided.
    const step = offering.then(() => offers(active, hits));
    offering = step.catch(() => undefined);
    return step;
  }

  async function offers(active: ActivePage | undefined, hits: readonly ShownItem[]): Promise<Offered> {
    const found: SaveOffer[] = [];
    for (const held of ctx.held.all()) {
      // One that cannot be offered now stays held and hides no other.
      const offer = await offerOf(held, active, hits).catch(() => undefined);
      if (offer !== undefined) found.push(offer);
    }
    const pick = found.find((o) => o.from.here) ?? (await clientOffer(active, hits).catch(() => undefined)) ?? found.find((o) => o.kind !== "already") ?? found[0];
    const more = found.filter((o) => o !== pick && o.kind !== "already").length;
    if (pick === undefined || pick.kind === "already") return { save: pick, more };
    const password = ctx.held.get(pick.id)?.password;
    const reused = password === undefined ? [] : await reusedElsewhere(password, pageOf(pick.from.origin, active));
    return { save: reused.length > 0 ? { ...pick, reused } : pick, more };
  }

  /** The page a login was submitted on, as the matching needs it. */
  function pageOf(origin: string, active: ActivePage | undefined): ActivePage {
    return active?.origin === origin ? active : { tabId: null, origin, url: `${origin}/`, https: origin.startsWith("https:") };
  }

  function offerSite(origin: string, active: ActivePage | undefined): OfferSite {
    const { host, registrable, sigilSvg } = pageInfo(pageOf(origin, active));
    return { origin, host, registrable, sigilSvg, here: active?.origin === origin };
  }

  /** The offer for one held login: always about the site it was submitted on, never about the open page. */
  async function offerOf(held: Held, active: ActivePage | undefined, hits: readonly ShownItem[]): Promise<SaveOffer | undefined> {
    const from = offerSite(held.origin, active);
    const own = async () => (from.here ? hits : (await c().autofillCandidates(siteOf(pageOf(held.origin, active)))).hits.map((x) => shown(x.item)));
    if (held.verdict === undefined) {
      // The comparison runs only now, when the user opened the popup (prompt-no-oracle item 3).
      const matches = await own();
      const found = await ctx.held.judge(held, async () => decide(held.username, held.password, await knownOf(matches), held.current));
      if (found === undefined) return undefined;
      if (found.kind === "already") {
        ctx.saveChanged();
        const item = matches.find((h) => h.id === found.id);
        return item === undefined ? undefined : { kind: "already", item, from };
      }
    }
    if (held.verdict === undefined) return undefined;
    if (held.verdict.kind === "update") {
      const item = await stillThere(held.verdict.itemId);
      if (item !== undefined) return { kind: "update", id: held.id, username: held.username, item, from };
      // The item to update is gone (deleted here or on another device): the
      // password is still the only copy, so it is offered as a new login.
      held.verdict = { kind: "new" };
    }
    return { kind: "save", id: held.id, username: held.username, from };
  }

  /** Pending saves the client keeps itself (the fake client's demo data), for this page only. */
  async function clientOffer(active: ActivePage | undefined, hits: readonly ShownItem[]): Promise<SaveOffer | undefined> {
    if (active === undefined) return undefined;
    const here = parseOrigin(active.origin);
    const pending = (await orUnsupported(() => c().pendingSaveList(), [])).find((p) => p.origin.scheme === here.scheme && p.origin.host === here.host && p.origin.port === here.port);
    if (pending === undefined) return undefined;
    const from = offerSite(active.origin, active);
    if (pending.kind.kind === "new") return { kind: "save", id: pending.id, username: pending.username, from };
    const itemId = pending.kind.itemId;
    const item = hits.find((h) => h.id === itemId) ?? shown((await c().vaultGet(itemId)).summary);
    return { kind: "update", id: pending.id, username: pending.username, item, from };
  }

  /** An item that is neither deleted nor in the trash. */
  async function stillThere(id: string): Promise<ShownItem | undefined> {
    try {
      const { summary } = await c().vaultGet(id);
      return summary.trashedAt === undefined ? shown(summary) : undefined;
    } catch (e) {
      if (codeOf(e) === "NotFound") return undefined;
      throw e;
    }
  }

  /** The Match items' usernames and passwords, for `decide` (popup open only, memory only). */
  async function knownOf(hits: readonly ShownItem[]): Promise<Known[]> {
    const out: Known[] = [];
    for (const h of hits) {
      const item = await c().vaultGet(h.id);
      const text = async (kind: string): Promise<string | undefined> => {
        const f = item.fields.find((x) => x.kind === kind);
        if (f === undefined) return undefined;
        if (f.value.kind === "plain") return f.value.value;
        if (f.value.kind === "hidden") {
          try {
            return await c().vaultReveal(f.value.handle);
          } catch (e) {
            // An "ask again" item keeps its password to itself. It counts as
            // unknown, so the same username offers an update.
            if (codeOf(e) === "RepromptRequired") return undefined;
            throw e;
          }
        }
        return undefined;
      };
      out.push({ id: h.id, username: (await text("username")) ?? (await text("email")), password: await text("password") });
    }
    return out;
  }

  /**
   * Mirrors "never ask to save on" into storage.session as hashes (SCR-03
   * item 2 (b)), so a capture is checked the same way locked or unlocked.
   */
  async function mirrorNever(removed: readonly string[] = []): Promise<void> {
    const list = (await orUnsupported(() => c().settingsGet(), undefined))?.neverSaveHosts ?? [];
    // Added to what is there: the client has the list only in memory (ADR
    // 0713), so after a restart of the background the hashes know more.
    const kept = new Set(((await ctx.api.storage.session.get(NEVER_KEY))[NEVER_KEY] ?? []) as string[]);
    for (const h of await Promise.all(removed.map(neverHash))) kept.delete(h);
    for (const h of await Promise.all(list.map(neverHash))) kept.add(h);
    await ctx.api.storage.session.set({ [NEVER_KEY]: [...kept] });
  }

  /**
   * Answers a save card the background holds itself. While the answer is
   * worked on it cannot be given twice; if it fails, the question is back
   * with its password (a lock drops both).
   */
  async function answerHeld(id: string, answer: "save" | "notNow" | "never"): Promise<boolean> {
    const taken = ctx.held.take(id);
    if (taken === undefined) return false;
    try {
      await carryOut(taken.held, answer);
    } catch (e) {
      taken.back();
      throw e;
    }
    return true;
  }

  async function carryOut(held: Held, answer: "save" | "notNow" | "never"): Promise<void> {
    if (answer === "save") {
      if (held.verdict?.kind === "update") {
        const { itemId } = held.verdict;
        const item = await c().vaultGet(itemId);
        await c().vaultUpdate(itemId, item.revision, passwordDraft(item, held.password, "Password"));
      } else {
        await c().vaultCreate(newLoginDraft(held.origin, held.username, held.password, { username: "Username", password: "Password" }));
      }
    } else if (answer === "never") {
      const settings = await orUnsupported(() => c().settingsGet(), undefined);
      const host = new URL(held.origin).hostname;
      ctx.held.dropHost(host);
      const hosts = settings === undefined || settings.neverSaveHosts.includes(host) ? settings?.neverSaveHosts ?? [] : [...settings.neverSaveHosts, host];
      if (settings !== undefined && hosts !== settings.neverSaveHosts) await orUnsupported(() => c().settingsSet({ ...settings, neverSaveHosts: hosts }), undefined);
      // Kept in the hashed list even where the client has no settings yet.
      const kept = ((await ctx.api.storage.session.get(NEVER_KEY))[NEVER_KEY] ?? []) as string[];
      await ctx.api.storage.session.set({ [NEVER_KEY]: [...new Set([...kept, ...(await Promise.all(hosts.map(neverHash))), await neverHash(host)])] });
    }
  }

  const status = (s: Status): Status => {
    ctx.changed(s);
    return s;
  };

  const demoUrl = () => ctx.demoPage.url;
  function pageInfo(page: ActivePage): PageInfo {
    const origin = parseOrigin(page.origin);
    // Public Suffix List with private entries (`pr-match`, C-08); an IP
    // address or `localhost` stands for itself.
    const registrable = registrableDomain(origin.host) ?? origin.host;
    return { origin: page.origin, host: origin.host, registrable, sigilSvg: sigil("web", origin.host), tabId: page.tabId };
  }

  /**
   * The items of other sites than `page` that hold this submitted password
   * (spec/protocol.md §13, "Reuse warning"): on a copy of a bank's page
   * the user is told that the password belongs to the bank. Runs only when
   * the popup opens, like every comparison with stored passwords.
   */
  async function reusedElsewhere(password: string, page: ActivePage): Promise<ReusedLogin[]> {
    const out: ReusedLogin[] = [];
    for (const item of await c().itemsWithPassword(password)) {
      const r = await relationTo(ctx.core, page, item.id);
      if (!r.match) out.push({ item: shown(item), current: r.current, ...(r.saved === undefined ? {} : { saved: r.saved }) });
    }
    return out;
  }

  /** A change of the master password, with a word if a lock cut it. */
  const changing = async (change: Promise<void>): Promise<null> => {
    try {
      await change;
    } catch (e) {
      // A lock cut the change: the lock screen says that its outcome is unknown.
      const now = c().status();
      if (ctx.lockedBy !== undefined && now.lock === "locked" && codeOf(e) === "InvalidState") {
        ctx.lockedBy.value = "passwordChange";
        status(now);
      }
      throw e;
    }
    return null;
  };
  const appState = async (): Promise<AppState> => {
    const s = c().status();
    const state: AppState = {
      status: ctx.shown(s),
      unlock: s.lock === "locked" ? await orUnsupported(() => c().unlockMethods(), { pin: false, platformKey: false }) : undefined,
      homeSeal: s.lock === "noAccount" ? undefined : c().homeSeal(96, true),
      demo: ctx.core.demo,
      since: STARTED,
      mode: await readMode(),
      ...(s.lock === "locked" && ctx.lockedBy?.value !== undefined ? { lockedBy: ctx.lockedBy.value } : {}),
      saveWaiting: ctx.held.size > 0 || (s.lock === "unlocked" && (await orUnsupported(() => c().pendingSaveList(), [])).length > 0),
    };
    return state;
  };
  return {
    "app.state": async () => {
      for (;;) {
        const before = c().status().lock;
        try {
          return await appState();
        } catch (e) {
          // A lock or the end of the account came in between: then what is now.
          if (c().status().lock === before) throw e;
        }
      }
    },
    "lock.password": async ({ password }) => {
      const s = await c().unlockWithPassword(password);
      await ctx.core.noteLock(true);
      await mirrorNever().catch(() => undefined);
      await ctx.core.ensureExtras();
      return status(s);
    },
    "lock.pin": async ({ pin }) => {
      const s = await c().unlockWithPin(pin);
      await ctx.core.noteLock(true);
      await mirrorNever().catch(() => undefined);
      await ctx.core.ensureExtras();
      return status(s);
    },
    "lock.lock": async () => {
      const s = await c().lock();
      ctx.held.clear();
      await ctx.clipboard?.clearNow().catch(() => undefined);
      await ctx.core.noteLock(false).catch(() => undefined);
      return status(s);
    },
    activity: () => Promise.resolve(null),
    "access.confirm": async ({ password }) => {
      await c().confirmAccess({ kind: "password", value: password });
      return null;
    },
    "popup.open": async () => {
      const s = c().status();
      const active = await activePage(ctx.api, demoUrl());
      const page = active === undefined ? undefined : pageInfo(active);
      const data: PopupData = { status: ctx.shown(s), page, hits: [], related: [], recent: [], save: undefined, saveMore: 0 };
      if (s.lock !== "unlocked") return data;
      const seen = new Set<string>();
      if (active !== undefined && page !== undefined) {
        const found = await c().autofillCandidates(siteOf(active));
        data.hits = found.hits.map((x) => shown(x.item));
        data.related = found.related.map((x) => shown(x.item));
        for (const x of [...found.hits, ...found.related]) seen.add(x.item.id);
        const known = [...found.hits, ...found.related].find((x) => x.item.sigil.kind === "web");
        if (known !== undefined) page.registrable = known.item.sigil.key;
      }
      // The list must open even if the offer cannot be made; it stays held.
      const offered = await saveOffer(active, data.hits).catch(() => undefined);
      data.save = offered?.save;
      data.saveMore = offered?.more ?? 0;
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
    "gen.save": async ({ password, page: seen }) => {
      const page = await samePage(ctx.api, demoUrl(), seen);
      return detail(await c().vaultCreate(newLoginDraft(page.origin, undefined, password, { username: "Username", password: "Password" })));
    },
    "totp.capture": async () => {
      const tabs = ctx.api.tabs;
      if (tabs.captureVisibleTab === undefined) throw invalid("capture");
      // The active tab of the window the popup belongs to (activeTab grants this after the click).
      return tabs.captureVisibleTab(undefined, { format: "png" });
    },
    "totp.add": async ({ id, uri }) => {
      // The client checks the URI (secret, digits, period, algorithm) before anything is stored.
      await c().totpParseSetup(uri);
      const item = await c().vaultGet(id);
      return detail(await c().vaultUpdate(id, item.revision, totpDraft(item, uri, "One-time code")));
    },
    "vault.create": async ({ draft }) => detail(await c().vaultCreate(draft)),
    "vault.update": async ({ id, revision, draft }) => detail(await c().vaultUpdate(id, revision, draft)),
    "vault.restoreRevision": async ({ id, revision }) => detail(await c().vaultRestoreRevision(id, revision)),
    "vault.addAttachment": async ({ id, name, data }) => {
      await c().vaultAddAttachment(id, name, fromBase64(data));
      return detail(await c().vaultGet(id));
    },
    "vault.attachment": async ({ id, attachment }) => toBase64(await c().vaultAttachment(id, attachment)),
    "vault.removeAttachment": async ({ id, attachment }) => {
      await c().vaultRemoveAttachment(id, attachment);
      return detail(await c().vaultGet(id));
    },
    "vault.conflicts": async () => (await c().conflictsList()).map((x) => shown(x.item)),
    "vault.resolveConflict": async ({ id, conflict, resolution }) => detail(await c().conflictsResolve(id, conflict, resolution)),
    "vault.trash": async ({ id }) => {
      await c().vaultTrash(id);
      return null;
    },
    "vault.restore": async ({ id }) => {
      await c().vaultRestore(id);
      return null;
    },
    "vault.deleteForever": async ({ id }) => {
      // Only from the trash: a slip in the item view cannot erase a live
      // item. One that nobody can read cannot go there.
      const { summary } = await c().vaultGet(id);
      if (summary.trashedAt === undefined && !neverRead(summary)) throw invalid("id");
      await c().vaultDeleteForever(id);
      return null;
    },
    "vault.reveal": async ({ handle }) => c().vaultReveal(handle),
    "vault.tags": async () => c().vaultTags(),
    "vault.archive": async ({ id, archived }) => {
      await c().vaultSetArchived(id, archived);
      return null;
    },
    "vault.duplicate": async ({ id }) => detail(await c().vaultDuplicate(id)),
    "vault.emptyTrash": async () => c().vaultEmptyTrash(),
    "vault.templates": async () => c().templatesList(),
    "templates.list": async () => c().templatesList(),
    "vault.history": async ({ id }) => c().vaultHistory(id),
    "vault.favorite": async ({ id, favorite }) => {
      await c().vaultSetFavorite(id, favorite);
      return null;
    },
    "totp.code": async ({ id }) => c().totpCode(id),
    "devices.list": async () => {
      // A real device is named at setup (ADR 0603) and keeps that name
      // until the user changes it (`devices.rename`, SCR-10): listing the
      // devices never writes a chain entry.
      const list = (await c().devicesList()).map((d) => ({ ...d, name: demoName(d.name) }));
      const own = list.find((d) => d.thisDevice);
      if (own !== undefined) own.platform = ctx.browser;
      return list;
    },
    "devices.rename": async ({ name }) => {
      await c().devicesRenameThisDevice(name);
      return null;
    },
    "devices.stayPreview": async ({ removing }) => {
      const p = await c().devicesStayPreview(removing ?? undefined);
      return {
        ...p,
        devices: p.devices.map((d) => ({
          ...d,
          device: { ...d.device, name: demoName(d.device.name) },
          addedBy: d.addedBy.kind === "device" ? { ...d.addedBy, name: demoName(d.addedBy.name) } : d.addedBy,
        })),
      };
    },
    "devices.revoke": async ({ id, wasUnlocked, stay, password }) => {
      const outcome = await c().devicesRevoke(id, wasUnlocked, stay, { kind: "password", value: password });
      return { ...outcome, changePasswords: outcome.changePasswords.map(shown) };
    },
    // `outdated`: a removed device has its keys. The page offers a new one, which replaces it, and keeps the reminder (ADR 0809, 0817).
    "devices.rotation": async () => {
      const open = await c().rotationState();
      return open === undefined ? null : { ...open, outdated: c().rotationOutdated() };
    },
    "devices.startPairing": async () => c().devicesStartPairing(),
    "devices.pairingStatus": async ({ id }) => c().devicesPairingStatus(id),
    // Fails closed: the client checks the password (platform KDF) before it hands over any key.
    "devices.confirmPairing": async ({ id, matches, password }) => c().devicesConfirmPairing(id, matches, { kind: "password", value: password }),
    "account.changePassword": async ({ old, new: next }) => changing(c().changePassword(old, next)),
    "account.changeKnownPassword": async ({ old, new: next }) => changing(c().changeKnownPassword(old, next)),
    "account.newKeysDue": async () => c().newKeysDue(),
    // `checked`: the server confirmed that this kit opens the account now (ADR 0836). `passwordSet`: it needs another master password, set then (ADR 0838).
    "account.kit": async ({ password }) => {
      const kit = await c().emergencyKit({ kind: "password", value: password });
      return { ...kit, checked: c().kitChecked(), passwordSet: c().kitPasswordSet() };
    },
    "account.rotate": async ({ stay, password }) => c().rotateKeys(stay, { kind: "password", value: password }),
    "account.confirmRotationKit": async () => c().confirmRotationKit(),
    "recovery.create": async ({ password }) => c().createRecoveryCode({ kind: "password", value: password }),
    "recovery.remove": async ({ password }) => {
      await c().removeRecoveryCode({ kind: "password", value: password });
      return null;
    },
    "recovery.status": async () => c().hasRecoveryCode(),
    "recovery.lost": async () => c().recoveryCodeLost(),
    "account.securityLog": async () => c().securityLog(),
    // A locked device keeps its id (ADR 0125); a new device joins with the kit link.
    "recovery.login": async ({ code, newPassword, kit }) => {
      const browser = ctx.browser;
      const device = { name: browser === "firefox" ? "Firefox" : "Chromium", platform: browser };
      const s = await c().loginWithRecoveryCode(kit === null ? undefined : { kit: kit.trim(), device }, code, newPassword);
      if (kit === null) {
        await ctx.core.noteLock(true);
        await mirrorNever().catch(() => undefined);
        await ctx.core.ensureExtras();
      } else {
        await ctx.core.noteAccount();
      }
      return status(s);
    },
    "transfer.import": async ({ kind, data, password }) => c().importFile(kind, fromBase64(data), password === "" ? undefined : password),
    "transfer.export": async ({ master, password }) => {
      const { file, items, leftOut } = await c().exportFile(master, password);
      return { file: toBase64(file), items, leftOut };
    },
    "settings.get": async () => orUnsupported(() => c().settingsGet(), { ...DEFAULT_SETTINGS, serverUrls: c().status().account?.serverUrls ?? [] }),
    "settings.set": async ({ settings }) => {
      const before = (await orUnsupported(() => c().settingsGet(), DEFAULT_SETTINGS)).neverSaveHosts;
      const saved = await c().settingsSet(settings);
      await mirrorNever(before.filter((h) => !saved.neverSaveHosts.includes(h))).catch(() => undefined);
      // The key hold reads the lock time again.
      status(c().status());
      return saved;
    },
    "health.report": async () => {
      const r = await c().healthReport();
      return {
        score: r.score,
        checked: r.checked,
        weak: r.weak.map(shown),
        reused: r.reused.map((g) => g.map(shown)),
        old: r.old.map(shown),
        noSecondFactor: r.noSecondFactor.map(shown),
        totpOffered: r.totpOffered.map(shown),
        noUrl: r.noUrl.map(shown),
      };
    },
    "diag.check": async () => {
      const url = c().status().account?.serverUrls[0] ?? "";
      return c().diagnosticsCheckServer(url);
    },
    "sync.state": async () => c().syncState(),
    "app.concerns": async () => {
      const s = c().status();
      if (s.lock !== "unlocked") return { passwordBy: null };
      const by = await c().passwordChangedBy().catch(() => undefined);
      const device = by === undefined ? undefined : (await c().devicesList()).find((d) => d.id === by.deviceId);
      return {
        passwordBy: by === undefined || device === undefined ? null : { name: device.name, time: by.time, keys: by.kind === "keysRotated" },
      };
    },
    "clipboard.copied": async () => {
      if (ctx.clipboard === undefined) return { until: null };
      const settings = await orUnsupported(() => c().settingsGet(), DEFAULT_SETTINGS).catch(() => DEFAULT_SETTINGS);
      return { until: await ctx.clipboard.schedule(settings.clipboardClearSecs) };
    },
    "sync.now": async () => {
      const r = await c().syncNow();
      status(c().status());
      return r;
    },
    "restored.look": async () => {
      try {
        const phase = (await c().syncRestorePhase()) ?? null;
        return { phase, keeps: phase !== null && c().holdsBack(), late: null };
      } catch (e) {
        const late = await c().syncReanchorPreview().catch(() => undefined);
        if (late?.needed !== true) throw e;
        return { phase: null, keeps: false, late };
      } finally {
        status(c().status());
      }
    },
    "restored.finish": async ({ headSeq, lost }) => {
      try {
        await c().syncFinishRestore(headSeq, lost);
      } finally {
        status(c().status());
      }
      return null;
    },
    "restored.bringOver": async ({ password }) => {
      try {
        return (await c().syncReanchor(password)).carriedOver;
      } finally {
        status(c().status());
      }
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
    "setup.pair": async ({ link }) => {
      const browser = navigator.userAgent.includes("Firefox/") ? "firefox" : "chromium";
      return c().pairAsNewDevice(link, { name: browser === "firefox" ? "Firefox" : "Chromium", platform: browser });
    },
    "setup.confirmPair": async ({ id, matches }) => {
      const next = await c().confirmPairing(id, matches);
      if (matches) await ctx.core.noteAccount();
      status(c().status());
      return next;
    },
    "setup.kitStored": async () => {
      await c().confirmKitStored();
      return null;
    },
    "gen.password": async ({ options }) => c().generatorPassword(options),
    "gen.passphrase": async ({ options }) => c().generatorPassphrase(options),
    "gen.username": async ({ options }) => c().generatorUsername(options),
    "gen.history": async () => c().generatorHistory(),
    "gen.fillAndSave": async ({ options, page }) => generateAndFill(ctx.core, ctx.api, page, options, { username: "Username", password: "Password" }, ctx.fills),
    "setup.suggest": async () => c().generatorPassphrase({ words: 5, separator: "-", capitalize: false, includeNumber: true }),
    "mode.set": async ({ mode }) => {
      await ctx.api.storage.local.set({ [MODE_KEY]: mode });
      await syncCapture(ctx.api, mode).catch(() => false);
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
      if (await answerHeld(id, answer)) {
        ctx.saveChanged();
        return null;
      }
      if (answer === "save") await c().pendingSaveAccept(id);
      else if (answer === "never") await c().pendingSaveNeverForSite(id);
      else await c().pendingSaveDismiss(id);
      ctx.saveChanged();
      return null;
    },
    "save.capture": async ({ username, password, current }, sender) => {
      // Content scripts only (router); the origin is the browser's, top frame only.
      if (sender.kind !== "content" || sender.frameId !== 0) return null;
      const now = Date.now();
      const { tabId, origin } = sender;
      if (password === "") {
        if (username !== null && username.trim() !== "") ctx.carried.set(tabId, { origin, username: username.trim(), until: now + CAPTURE_MS });
        return null;
      }
      const step = ctx.carried.get(tabId);
      const carried = step !== undefined && step.origin === origin && now <= step.until ? step.username : undefined;
      ctx.carried.delete(tabId);
      const user = username !== null && username.trim() !== "" ? username.trim() : carried;
      // SCR-03 item 2 (b): "never for this site", from the hashed copy in
      // storage.session (the same whether the vault is locked or not).
      const never = (await ctx.api.storage.session.get(NEVER_KEY))[NEVER_KEY];
      if (Array.isArray(never) && never.includes(await neverHash(new URL(origin).hostname))) return null;
      // SCR-03 item 2 (a): exactly what PassReach filled raises no badge.
      // Compared with the fill record only, never with stored passwords.
      if (await ctx.fills.filled(tabId, origin, user, password, now)) return null;
      ctx.held.add({ origin, username: user, password, ...(current === null ? {} : { current }) });
      ctx.saveChanged();
      return null;
    },
    "save.edit": ({ id, username }) => {
      const held = ctx.held.get(id);
      if (held === undefined) return Promise.reject(invalid("id"));
      held.username = username === null || username.trim() === "" ? undefined : username.trim();
      return Promise.resolve(null);
    },
    "demo.reset": async ({ scenario, extraItems }) => {
      await ctx.core.reset(scenario, extraItems);
      sigils.clear();
      ctx.held.clear();
      return status(c().status());
    },
    "demo.trust": ({ trust }) => {
      c().fakeSetTrust(trust);
      return Promise.resolve(status(c().status()));
    },
    "demo.unreadable": () => {
      c().fakeAddUnreadable();
      return Promise.resolve(null);
    },
    "demo.connection": ({ connection }) => {
      c().fakeSetConnection(connection);
      return Promise.resolve(status(c().status()));
    },
    "fill.remember": async ({ id, page: seen }) => {
      const page = await samePage(ctx.api, demoUrl(), seen);
      // The client refuses anything but a Related item (08 §6: no quick remember for unrelated sites).
      await c().autofillRememberSite(siteOf(page), id);
      return { host: parseOrigin(page.origin).host };
    },
    "fill.relation": async ({ id, page: seen, frameOrigin }) => relationTo(ctx.core, await samePage(ctx.api, demoUrl(), seen), id, frameOrigin),
    "fill.item": async (ask) => fillItem(ctx.core, ctx.api, ask, ctx.fills),
    "passkey.request": async (ask, sender) => {
      if (sender.kind !== "content" || ctx.passkeys === undefined) return { use: "browser" };
      return ctx.passkeys.request(ask, sender);
    },
    "passkey.abort": (_params, sender) => Promise.resolve(sender.kind !== "content" || ctx.passkeys === undefined ? null : ctx.passkeys.abort(sender)),
    "passkey.pending": async ({ id }) => {
      if (ctx.passkeys === undefined) throw invalid("id");
      return ctx.passkeys.pending(id);
    },
    "passkey.decide": async ({ id, choice, credentialId, itemId, replace, password }) => {
      if (ctx.passkeys === undefined) throw invalid("id");
      const r = await ctx.passkeys.decide(id, choice, credentialId, itemId, replace, password);
      if (choice === "passreach") ctx.changed(ctx.core.client.status());
      return r;
    },
    "passkeys.get": async () => passkeyOffer(ctx.api),
    "passkeys.set": async ({ on }) => {
      await ctx.api.storage.local.set({ [PASSKEYS_OFF_KEY]: !on });
      await syncPasskeyScripts(ctx.api).catch(() => false);
      return passkeyOffer(ctx.api);
    },
    "demo.page": ({ url }) => {
      ctx.demoPage.url = url;
      return Promise.resolve(null);
    },
    "demo.capture": ({ url, username, password }) => {
      const origin = new URL(url).origin;
      if (!/^https?:/.test(origin)) return Promise.reject(new Error("not a web page"));
      ctx.held.add({ origin, username, password });
      ctx.saveChanged();
      return Promise.resolve(null);
    },
  };
}

/** Bytes to base64 in slices (no argument-count limit of fromCharCode). */
function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

/** Base64 to bytes; malformed input throws (the request fails). */
function fromBase64(text: string): Uint8Array {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
