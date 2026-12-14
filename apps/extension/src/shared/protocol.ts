// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The typed message channel between the extension's pages and the
// background (work package E-00, ADR 0601). One table, `API`, defines every
// request: its parameter check and which sender kinds may send it. The
// background authenticates a message by what the browser says about the
// sender (background/senders.ts), never by anything in the message, and
// answers only requests the allow-table grants to that sender kind.
//
// Extending the channel (E-01, E-05, …): add the request to `Api` with its
// result type, add its entry to `API` with a parser and the sender kinds,
// and a handler in background/handlers.ts. The type checker then insists
// on all three. A content-script request is added the same way, with
// `from: ["content"]`; nothing else changes.

import type {
  ClientError,
  Connection,
  Device,
  DiagResult,
  EmergencyKit,
  InviteInfo,
  ItemSummary,
  ItemView,
  ListFilter,
  Revision,
  RevokeOutcome,
  SecretHandle,
  Settings,
  Status,
  SyncReport,
  SyncState,
  TagCount,
  TotpCode,
  TrustState,
  UnlockMethods,
  UserMessage,
  WasUnlocked,
} from "./core";

export const PROTOCOL_VERSION = 1;

/** Extension pages, by the file the browser reports as the sender's URL. */
export type PageKind = "popup" | "vault" | "setup";
/** Every kind of sender the background can tell apart. */
export type SenderKind = PageKind | "content";

export const PAGE_PATHS: Readonly<Record<string, PageKind>> = {
  "/popup.html": "popup",
  "/vault.html": "vault",
  "/setup.html": "setup",
};

/** An item summary with its sigil already rendered (SVG text from pr-sigil). */
export type ShownItem = ItemSummary & { sigilSvg: string };

/** The page a popup was opened on, as the browser reports its tab. */
export interface PageInfo {
  /** `scheme://host[:port]`. */
  origin: string;
  /** Host in A-label form. */
  host: string;
  /**
   * The registrable domain of the host, as the client computed it for a
   * matching item's sigil; without one, the host's last two labels (the
   * Public Suffix List arrives with C-08). Only for the bold part of the
   * hostname, never for a decision.
   */
  registrable: string;
  /** The sigil of the page's registrable domain. */
  sigilSvg: string;
}

export interface AppState {
  status: Status;
  /** Only when locked: which quick unlock methods exist (09 §6.1). */
  unlock: UnlockMethods | undefined;
  /** This device's home seal (Nacht colours), whenever an account exists. */
  homeSeal: string | undefined;
  /** True in a build that runs on the fake client (always in E-00). */
  demo: boolean;
  /** When this background started (ms since 1970): tells a restarted background from a running one. */
  since: number;
}

export interface PopupData {
  status: Status;
  page: PageInfo | undefined;
  hits: ShownItem[];
  related: ShownItem[];
  recent: ShownItem[];
}

export interface ItemDetail {
  item: ItemView;
  sigilSvg: string;
}

export interface ShownHealth {
  score: number;
  checked: number;
  weak: ShownItem[];
  reused: ShownItem[][];
  old: ShownItem[];
  noSecondFactor: ShownItem[];
}

// --- Basic fill (E-05 sprint cut, branch sprint-fill) --------------------------
// The popup asks the background to fill an item into the active tab
// ("fill.item"); the keyboard command does the same for the page's first
// Match. The background checks the level (spec/protocol.md §13), injects
// the content script (fill.js) into the tab's top frame only and sends it
// one FillCommand. Nothing reaches a page before the user chose to fill
// (SCR-04: the page never sees vault content otherwise).

/** What the user confirmed in the popup: nothing (a Match), a Related or an Unrelated fill. */
export type FillConfirm = "none" | "related" | "unrelated";

/**
 * `filled`: values written; `noForm`: no login field in the page's top frame;
 * `needsConfirm`: the item is Related/Unrelated or the page is plain http
 * and the popup must confirm first; `noPage`: the active tab is no web page;
 * `noSecret`: the item has neither username nor password.
 */
export type FillOutcome = "filled" | "noForm" | "needsConfirm" | "noPage" | "noSecret";

export interface FillResult {
  outcome: FillOutcome;
  /** Which fields were written (both false unless `filled`). */
  username: boolean;
  password: boolean;
}

/** Background → content script (tabs.sendMessage, frame 0). Never sent by a page. */
export interface FillCommand {
  v: typeof PROTOCOL_VERSION;
  kind: "fill.do";
  /** The origin the background checked; the content script fills only if its own origin equals it. */
  origin: string;
  username: string | undefined;
  password: string | undefined;
}

/** Content script → background, the answer to a FillCommand. */
export interface FillReport {
  username: boolean;
  password: boolean;
}

export type DemoScenario = "noAccount" | "locked" | "unlocked";

type Empty = Record<string, never>;

/** Every request: its parameters and its result. */
export interface Api {
  "app.state": [Empty, AppState];
  "lock.password": [{ password: string }, Status];
  "lock.pin": [{ pin: string }, Status];
  "lock.lock": [Empty, Status];
  "popup.open": [Empty, PopupData];
  "vault.list": [{ filter: ListFilter }, ShownItem[]];
  "vault.search": [{ query: string }, ShownItem[]];
  "vault.get": [{ id: string }, ItemDetail];
  "vault.reveal": [{ handle: SecretHandle }, string];
  "vault.tags": [Empty, TagCount[]];
  "vault.history": [{ id: string }, Revision[]];
  "vault.favorite": [{ id: string; favorite: boolean }, null];
  "totp.code": [{ id: string }, TotpCode];
  "devices.list": [Empty, Device[]];
  "devices.revoke": [{ id: string; wasUnlocked: WasUnlocked; password: string }, RevokeOutcome];
  "settings.get": [Empty, Settings];
  "settings.set": [{ settings: Settings }, Settings];
  "health.report": [Empty, ShownHealth];
  "diag.check": [Empty, DiagResult[]];
  "sync.state": [Empty, SyncState];
  "sync.now": [Empty, SyncReport];
  "setup.invite": [{ link: string }, InviteInfo & { sigilSvg: string }];
  "setup.create": [{ link: string; password: string }, EmergencyKit];
  "setup.kitStored": [Empty, null];
  "demo.reset": [{ scenario: DemoScenario; extraItems: number }, Status];
  "demo.trust": [{ trust: TrustState }, Status];
  "demo.connection": [{ connection: Connection }, Status];
  "demo.page": [{ url: string | null }, null];
  "fill.item": [{ id: string; confirm: FillConfirm }, FillResult];
}

export type Kind = keyof Api;
export type Params<K extends Kind> = Api[K][0];
export type Result<K extends Kind> = Api[K][1];

/** A request as it travels: version, kind and parameters, nothing else. */
export interface Request<K extends Kind = Kind> {
  v: typeof PROTOCOL_VERSION;
  kind: K;
  params: Params<K>;
}

/** Why the background refused or failed a request. */
export interface Failure {
  /** `forbidden` (sender or request refused), `invalid` (bad envelope or parameters), `internal`, or the client's error code. */
  code: string;
  /** The client error with its data, if the client failed. */
  error?: ClientError;
  /** The I-01 message for the user, if there is one. */
  message?: UserMessage;
}

export type Reply<T> = { ok: true; value: T } | { ok: false; failure: Failure };

/** Pushed on the "events" port: the background's state changed. */
export type Push = { kind: "status"; status: Status } | { kind: "items" };

// --- Parameter checks ----------------------------------------------------------
// The background trusts no field of a message. Each parser returns the
// parameters with exactly the expected keys, or undefined. Structured
// values (filters, settings, trust states) are checked once more, fully,
// when the WASM boundary deserializes them (ADR 0575).

type Parser<T> = (raw: Record<string, unknown>) => T | undefined;

const MAX_TEXT = 4096;

function text(v: unknown, max = MAX_TEXT): string | undefined {
  return typeof v === "string" && v.length <= max ? v : undefined;
}

function plainObject(v: unknown): Record<string, unknown> | undefined {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return undefined;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null ? (v as Record<string, unknown>) : undefined;
}

function oneOf<T extends string>(v: unknown, allowed: readonly T[]): T | undefined {
  return allowed.find((a) => a === v);
}

const none: Parser<Empty> = (raw) => (Object.keys(raw).length === 0 ? {} : undefined);

function fields<T>(keys: readonly string[], build: (raw: Record<string, unknown>) => T | undefined): Parser<T> {
  return (raw) => {
    const present = Object.keys(raw);
    if (present.length !== keys.length || !present.every((k) => keys.includes(k))) return undefined;
    return build(raw);
  };
}

function id(raw: Record<string, unknown>): { id: string } | undefined {
  const value = text(raw["id"], 128);
  return value === undefined || value === "" ? undefined : { id: value };
}

function struct<K extends string>(key: K) {
  return fields([key], (raw) => {
    const value = plainObject(raw[key]);
    return value === undefined ? undefined : ({ [key]: value } as unknown as Record<K, never>);
  });
}

interface Entry<K extends Kind> {
  parse: Parser<Params<K>>;
  /** The sender kinds allowed to send this request (the allow-table). */
  from: readonly SenderKind[];
}

const PAGES: readonly SenderKind[] = ["popup", "vault", "setup"];
const UNLOCKERS: readonly SenderKind[] = ["popup", "vault"];

/**
 * The allow-table and the parameter checks. Content scripts (E-05) are a
 * sender kind already; in E-00 no request lists them, so every message
 * from a web page's context is refused.
 */
export const API: { readonly [K in Kind]: Entry<K> } = {
  "app.state": { parse: none, from: PAGES },
  "lock.password": { parse: fields(["password"], (r) => { const p = text(r["password"]); return p === undefined ? undefined : { password: p }; }), from: UNLOCKERS },
  "lock.pin": { parse: fields(["pin"], (r) => { const p = text(r["pin"], 256); return p === undefined ? undefined : { pin: p }; }), from: UNLOCKERS },
  "lock.lock": { parse: none, from: UNLOCKERS },
  "popup.open": { parse: none, from: ["popup"] },
  "vault.list": { parse: struct("filter"), from: ["vault"] },
  "vault.search": { parse: fields(["query"], (r) => { const q = text(r["query"], 512); return q === undefined ? undefined : { query: q }; }), from: ["popup", "vault"] },
  "vault.get": { parse: fields(["id"], id), from: ["popup", "vault"] },
  "vault.reveal": { parse: struct("handle"), from: ["popup", "vault"] },
  "vault.tags": { parse: none, from: ["vault"] },
  "vault.history": { parse: fields(["id"], id), from: ["vault"] },
  "vault.favorite": {
    parse: fields(["id", "favorite"], (r) => {
      const item = id(r);
      return item === undefined || typeof r["favorite"] !== "boolean" ? undefined : { id: item.id, favorite: r["favorite"] };
    }),
    from: ["vault"],
  },
  "totp.code": { parse: fields(["id"], id), from: ["popup", "vault"] },
  "devices.list": { parse: none, from: ["vault"] },
  "devices.revoke": {
    parse: fields(["id", "wasUnlocked", "password"], (r) => {
      const item = id(r);
      const was = oneOf(r["wasUnlocked"], ["no", "yes", "unsure"] as const);
      const password = text(r["password"]);
      return item === undefined || was === undefined || password === undefined ? undefined : { id: item.id, wasUnlocked: was, password };
    }),
    from: ["vault"],
  },
  "settings.get": { parse: none, from: ["vault"] },
  "settings.set": { parse: struct("settings"), from: ["vault"] },
  "health.report": { parse: none, from: ["vault"] },
  "diag.check": { parse: none, from: ["popup", "vault"] },
  "sync.state": { parse: none, from: ["vault"] },
  "sync.now": { parse: none, from: ["popup", "vault"] },
  "setup.invite": { parse: fields(["link"], (r) => { const l = text(r["link"], 2048); return l === undefined ? undefined : { link: l }; }), from: ["setup"] },
  "setup.create": {
    parse: fields(["link", "password"], (r) => {
      const link = text(r["link"], 2048);
      const password = text(r["password"]);
      return link === undefined || password === undefined ? undefined : { link, password };
    }),
    from: ["setup"],
  },
  "setup.kitStored": { parse: none, from: ["setup"] },
  // Demo switches of the fake client (ADR 0603): extension pages only,
  // never content scripts; they disappear with the fake in E-01.
  "demo.reset": {
    parse: fields(["scenario", "extraItems"], (r) => {
      const scenario = oneOf(r["scenario"], ["noAccount", "locked", "unlocked"] as const);
      const extra = r["extraItems"];
      const ok = typeof extra === "number" && Number.isInteger(extra) && extra >= 0 && extra <= 10000;
      return scenario === undefined || !ok ? undefined : { scenario, extraItems: extra };
    }),
    from: ["vault"],
  },
  "demo.trust": { parse: struct("trust"), from: ["vault"] },
  "demo.connection": {
    parse: fields(["connection"], (r) => {
      const c = oneOf(r["connection"], ["online", "offline", "syncing"] as const);
      return c === undefined ? undefined : { connection: c };
    }),
    from: ["vault"],
  },
  "fill.item": {
    parse: fields(["id", "confirm"], (r) => {
      const item = id(r);
      const confirm = oneOf(r["confirm"], ["none", "related", "unrelated"] as const);
      return item === undefined || confirm === undefined ? undefined : { id: item.id, confirm };
    }),
    from: ["popup"],
  },
  "demo.page": {
    parse: fields(["url"], (r) => {
      if (r["url"] === null) return { url: null };
      const url = text(r["url"], 2048);
      return url === undefined ? undefined : { url };
    }),
    from: ["vault"],
  },
};

/** Whether `kind` names a request (own keys only: "toString" is no request). */
export function isKind(kind: unknown): kind is Kind {
  return typeof kind === "string" && Object.hasOwn(API, kind);
}

/**
 * Checks the envelope and the parameters of an incoming message. Returns
 * the request, or undefined for anything malformed.
 */
export function parseRequest(message: unknown): Request | undefined {
  const m = plainObject(message);
  if (m === undefined || m["v"] !== PROTOCOL_VERSION || !isKind(m["kind"])) return undefined;
  const keys = Object.keys(m);
  if (keys.length !== 3 || !keys.includes("params")) return undefined;
  const raw = plainObject(m["params"]);
  if (raw === undefined) return undefined;
  const kind = m["kind"];
  const params = (API[kind].parse as Parser<unknown>)(raw);
  return params === undefined ? undefined : ({ v: PROTOCOL_VERSION, kind, params } as Request);
}

/** Whether a sender of this kind may send this request. */
export function allowed(sender: SenderKind, kind: Kind): boolean {
  return API[kind].from.includes(sender);
}
