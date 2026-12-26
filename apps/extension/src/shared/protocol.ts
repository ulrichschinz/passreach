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
  ItemDraft,
  ItemSummary,
  ItemView,
  ListFilter,
  PairingOffer,
  PairingSession,
  PairingStatus,
  PassphraseOptions,
  PasswordOptions,
  UsernameOptions,
  GeneratedValue,
  Resolution,
  Revision,
  RevokeOutcome,
  RotationProgress,
  StayChoice,
  ReanchorPreview,
  RestorePhase,
  StayPreview,
  SecretHandle,
  SecurityEvent,
  Settings,
  Status,
  SyncReport,
  SyncState,
  TagCount,
  Template,
  TotpCode,
  TrustState,
  UnlockMethods,
  UserMessage,
  WasUnlocked,
} from "./core";

export const PROTOCOL_VERSION = 1;

/** Extension pages, by the file the browser reports as the sender's URL. */
export type PageKind = "popup" | "vault" | "setup" | "passkey";
/** Every kind of sender the background can tell apart. */
export type SenderKind = PageKind | "content";

export const PAGE_PATHS: Readonly<Record<string, PageKind>> = {
  "/popup.html": "popup",
  "/vault.html": "vault",
  "/setup.html": "setup",
  "/passkey.html": "passkey",
};

/** The open key rotation. `outdated`: a device was removed after it began, so only a new one ends it (ADR 0817). */
export type OpenRotation = RotationProgress & { outdated: boolean };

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
  /** The browser tab the page is in; null for the demo page of the fake client. */
  tabId: number | null;
}

/**
 * The page a request of the popup is about: the one the popup showed when
 * the user decided (ADR 0715). The background acts only if the active tab
 * still shows this origin; a page can navigate while a question stands.
 */
export interface PageRef {
  origin: string;
  tabId: number | null;
}

/**
 * How an item relates to a page or frame, from the client's matching, in
 * the form a warning must show (spec/protocol.md §13): hosts, `host:port`
 * when only the port differs, whole origins when a scheme matters.
 */
export interface PageRelation {
  /** What filling needs. */
  confirm: FillConfirm;
  /** The item is saved for this page or frame. */
  match: boolean;
  /** The page (or the page around the frame) is plain http. */
  insecure: boolean;
  /** What the item is saved for; absent without an address. */
  saved?: string;
  /** The page or frame. */
  current: string;
}

/** What the user must know and the client's status does not say. */
export interface Concerns {
  /** Another device changed the master password (Unix seconds), `keys`: by renewing the keys, and nobody has entered the one that counts now here yet. */
  passwordBy: { name: string; time: number; keys: boolean } | null;
}

/**
 * How much the extension may see of web pages (07 §4.1 point 4): Komfort
 * (field mark, hit count, save prompt; needs the optional permission for
 * all sites, asked for by E-05) or Streng (shortcut and popup only).
 */
export type ExtMode = "comfort" | "strict";

/** The client's status as the pages show it. */
export type ShownStatus = Status & {
  /** The server is there but asked for a pause (429): "offline" would name the wrong cause (ADR 0823). */
  serverBusy?: true;
};

export interface AppState {
  status: ShownStatus;
  /** Only when locked: which quick unlock methods exist (09 §6.1). */
  unlock: UnlockMethods | undefined;
  /** This device's home seal (Nacht colours), whenever an account exists. */
  homeSeal: string | undefined;
  /** True in a build that runs on the fake client (src/wasm.ts). */
  demo: boolean;
  /** When this background started (ms since 1970): tells a restarted background from a running one. */
  since: number;
  /** The mode chosen at setup; undefined until one is chosen. */
  mode: ExtMode | undefined;
  /** A submitted login waits to be saved (07 §4.3): the lock screen says why to unlock. */
  saveWaiting: boolean;
  /** Why the vault locked on its own, while it stays locked: idle timeout, the system locking the screen, or a restart of the browser or extension; or that a lock cut a password change whose outcome is unknown. */
  lockedBy?: "idle" | "system" | "restart" | "passwordChange";
}

/** An item of another site with the password that waits to be saved. */
export interface ReusedLogin {
  item: ShownItem;
  /** What the item is saved for and what this page is, as in PageRelation. */
  saved?: string;
  current: string;
}

/** The page a login was submitted on: the only site its save is for (ADR 0781). */
export interface OfferSite {
  /** `scheme://host[:port]`, from the browser. */
  origin: string;
  /** Host in A-label form. */
  host: string;
  /** For the bold part of the hostname, as in PageInfo. */
  registrable: string;
  sigilSvg: string;
  /** The popup's page is of this origin; else the card says that the login is of another site. */
  here: boolean;
}

/**
 * The save card of the popup (09 §6.2, 07 §4.3), decided only when the
 * popup opens: "already" when the login is saved as it is, "update" only
 * for a hit of the site it was submitted on, else "save". `from` is that
 * site, which the card names; the open page may be another one. `reused`:
 * items of other sites that hold the submitted password; the card warns
 * that the site may be a copy of one of them (spec/protocol.md §13).
 */
export type SaveOffer =
  | { kind: "save"; id: string; username: string | undefined; from: OfferSite; reused?: ReusedLogin[] }
  | { kind: "update"; id: string; username: string | undefined; item: ShownItem; from: OfferSite; reused?: ReusedLogin[] }
  | { kind: "already"; item: ShownItem; from: OfferSite };

export interface PopupData {
  status: ShownStatus;
  page: PageInfo | undefined;
  hits: ShownItem[];
  related: ShownItem[];
  recent: ShownItem[];
  /** The save card: a login submitted on this page's site first, else one of another site. */
  save: SaveOffer | undefined;
  /** How many more logins wait for an answer after this card. */
  saveMore: number;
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
  /** Part of noSecondFactor: the site offers one-time codes (offline list). */
  totpOffered: ShownItem[];
  /** Logins without an address. */
  noUrl: ShownItem[];
}

/** What an import did (f-export): counts and report lines, never a secret. */
export interface ImportOutcome {
  imported: number;
  total: number;
  /** Entries the vault already has; not imported again. */
  duplicates: number;
  skipped: string[];
}

/** Which file the user imports. */
export type ImportKind = "bitwarden" | "csv" | "passreach";

/** An encrypted export (PRX1): the file (base64), how many items are in it, and what it does not carry. */
export interface ExportOutcome {
  file: string;
  items: number;
  leftOut: string[];
}

/** The revoke outcome with the logins to change shown as list rows (07 §4.6). */
export type ShownRevokeOutcome = Omit<RevokeOutcome, "changePasswords"> & { changePasswords: ShownItem[] };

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
 * `noSecret`: the item has neither username nor password;
 * `pageChanged`: the tab no longer shows the page the user decided about;
 * `refused`: the form submits to another site, or the document is sandboxed;
 * `needsForm`: the form may want a new password (registration, reset), the
 * popup must ask; `destructive`: the form deletes something and the user
 * did not start in one of its fields (ADR 0204).
 */
export type FillOutcome = "filled" | "noForm" | "needsConfirm" | "noPage" | "noSecret" | "needsFrame" | "pageChanged" | "refused" | "needsForm" | "destructive";

export interface FillResult {
  outcome: FillOutcome;
  /** Which fields were written (both false unless `filled`). */
  username: boolean;
  password: boolean;
  /** `needsFrame`: the login form sits in a frame of this other origin; filling there needs a confirmation naming it. */
  frameOrigin?: string;
}

/** Background → content script (tabs.sendMessage, frame 0). Never sent by a page. */
export interface FillCommand {
  v: typeof PROTOCOL_VERSION;
  kind: "fill.do";
  /** The origin the background checked; the content script fills only if its own origin equals it. */
  origin: string;
  username: string | undefined;
  password: string | undefined;
  /** The item's current one-time code (TOTP), filled into a one-time-code field when the page shows one. */
  otp?: string;
  /** Set only after the user confirmed this cross-origin frame by name: only a subframe of exactly this origin answers. */
  frame?: string;
  /** Foreign origins on the page's own site the form may submit to (background, Public Suffix List). */
  targets?: string[];
  /** The user confirmed a form that may want a new password. */
  anyForm?: boolean;
}

/** Background → content script: put a generated password into the page's new-password fields (07 §4.4). */
export interface NewPasswordCommand {
  v: typeof PROTOCOL_VERSION;
  kind: "fill.newPassword";
  /** The origin the background checked; the content script fills only if its own origin equals it. */
  origin: string;
  password: string;
  /** As in FillCommand. */
  targets?: string[];
}

/** Content script → background, the answer to a NewPasswordCommand. */
export interface NewPasswordReport {
  filled: number;
  /** What the user typed as user name in that form, for the saved login. */
  username?: string;
  blocked?: string[];
}

/**
 * "Generate and save" (07 §4.4): `saved` — filled into the page and saved
 * at once as a new login `itemId`; `notSaved` — filled, but saving failed
 * (the value stays in the session history); `noForm` — no new-password
 * field in the page; `blocked` — the form submits to another origin;
 * `noPage` — no web page, locked, or plain http; `pageChanged` — the tab no
 * longer shows the page the popup named.
 */
export interface GenerateFillResult {
  outcome: "saved" | "notSaved" | "noForm" | "blocked" | "noPage" | "pageChanged";
  itemId?: string;
  host?: string;
  username?: string;
}
/**
 * Background → content script: one value into the field that has the
 * focus (context menu and keyboard commands, E-05). `role` says what the
 * value is, and the content script writes it only into a field fit for it
 * (a password only into a password field). Same origin rule as fill.do.
 */
export interface FieldCommand {
  v: typeof PROTOCOL_VERSION;
  kind: "fill.field";
  origin: string;
  role: FieldRole;
  value: string;
  /** A newly generated password: also into the empty password fields of the same form (the "repeat" field). */
  repeat?: boolean;
  /** As in FillCommand. */
  targets?: string[];
}
export type FieldRole = "username" | "password" | "otp";

/** Content script → background, the answer to a FillCommand. */
export interface FillReport {
  username: boolean;
  password: boolean;
  /** Whether a one-time code was filled (only when the command carried one). */
  otp?: boolean;
  /** Origins other than the page's the login form would submit to; set when nothing was filled for that reason. */
  blocked?: string[];
  /** Nothing filled: the form may want a new password. */
  unsure?: true;
  /** Nothing filled: the form deletes something, and the user did not start in it. */
  destructive?: true;
  /** Nothing filled: the document has no origin of its own (a CSP sandbox). */
  opaque?: true;
  /** Origins of visible cross-origin frames on a page without its own login fields (candidates for a confirmed frame fill). */
  frames?: string[];
}

export type DemoScenario = "noAccount" | "locked" | "unlocked";

type Empty = Record<string, never>;

// --- Passkeys (E-09) -----------------------------------------------------------
// Binary values travel as base64url text (runtime messages are JSON in
// Chromium). Nothing here is secret: a ceremony's answer is what the page
// receives anyway; private keys never leave the client.

/** A WebAuthn call of a page, as the bridge forwards it. The origin is never part of it. */
export interface PasskeyAsk {
  op: "create" | "get";
  /** The rpId the page asked for; null means the page's own host. */
  rpId: string | null;
  rpName: string;
  userName: string;
  userHandle: string;
  challenge: string;
  uv: "required" | "preferred" | "discouraged";
  /** allowCredentials (get) or excludeCredentials (create). */
  credentials: string[];
  /** pubKeyCredParams algorithms (create). */
  algs: number[];
}

/** What the page receives: fall back to the browser, cancel, or PassReach's answer. */
export type PasskeyOutcome =
  | { use: "browser" }
  | { use: "cancel" }
  | { use: "created"; id: string; clientDataJSON: string; attestationObject: string; authenticatorData: string; publicKey: string; alg: number }
  | { use: "asserted"; id: string; clientDataJSON: string; authenticatorData: string; signature: string; userHandle: string };

/** A stored passkey that a registration would replace. */
export interface PasskeyReplaced {
  credentialId: string;
  userName: string;
}

/** The ceremony the choice dialog shows. */
export interface PasskeyPending {
  op: "create" | "get";
  origin: string;
  rpId: string;
  rpName: string;
  userName: string;
  uv: "required" | "preferred" | "discouraged";
  /** Passkeys PassReach holds for this rpId (empty while locked). */
  candidates: { itemId: string; name: string; credentialId: string; userName: string }[];
  /**
   * create: logins for this site (Match level) the passkey may join instead
   * of a new item, each with the passkeys it would lose by that (SCR-17).
   */
  logins: { itemId: string; name: string; subtitle: string; replaces: PasskeyReplaced[] }[];
}

/** Every request: its parameters and its result. */
export interface Api {
  "app.state": [Empty, AppState];
  "lock.password": [{ password: string }, Status];
  "lock.pin": [{ pin: string }, Status];
  "lock.lock": [Empty, Status];
  /** The user did something in one of our pages (a key, a click): the idle time starts again (ADR 0712). */
  activity: [Empty, null];
  /** The master password again for items with "ask again"; the client then gives their values for five minutes (`RepromptRequired`, ADR 0714). */
  "access.confirm": [{ password: string }, null];
  "popup.open": [Empty, PopupData];
  "vault.list": [{ filter: ListFilter }, ShownItem[]];
  /** Search, within a view and tag when `filter` is given (the vault's chips). */
  "vault.search": [{ query: string; filter: ListFilter | null }, ShownItem[]];
  /** Items with a tag that starts with `prefix` (the Reichweite line's `#tag`). */
  "vault.tagged": [{ prefix: string }, ShownItem[]];
  "vault.get": [{ id: string }, ItemDetail];
  "vault.reveal": [{ handle: SecretHandle }, string];
  "vault.tags": [Empty, TagCount[]];
  /** The item types (templates) for the editor's type picker. */
  "templates.list": [Empty, Template[]];
  "vault.history": [{ id: string }, Revision[]];
  "vault.favorite": [{ id: string; favorite: boolean }, null];
  "vault.create": [{ draft: ItemDraft }, ItemDetail];
  "vault.update": [{ id: string; revision: number; draft: ItemDraft }, ItemDetail];
  "vault.restoreRevision": [{ id: string; revision: number }, ItemDetail];
  /** Encrypts and uploads a file (base64) as an attachment of the item (C-12). */
  "vault.addAttachment": [{ id: string; name: string; data: string }, ItemDetail];
  /** Downloads and decrypts an attachment; the content as base64. */
  "vault.attachment": [{ id: string; attachment: string }, string];
  /** Removes an attachment from the item (the blob stays, protocol §6.8). */
  "vault.removeAttachment": [{ id: string; attachment: string }, ItemDetail];
  /** The items with open conflicts (spec §7.2). */
  "vault.conflicts": [Empty, ShownItem[]];
  /** Keeps the current value or takes the other one of a conflict. */
  "vault.resolveConflict": [{ id: string; conflict: string; resolution: Resolution }, ItemDetail];
  /** Moves an item to the trash (restorable). */
  "vault.trash": [{ id: string }, null];
  /** Takes an item back out of the trash. */
  "vault.restore": [{ id: string }, null];
  /** Deletes a trashed item for good (a tombstone that syncs). */
  "vault.deleteForever": [{ id: string }, null];
  /** Moves an item into or out of the archive (kept, searchable, never offered for filling). */
  "vault.archive": [{ id: string; archived: boolean }, null];
  /** Copies an item; the copy is named "<name> (copy)". */
  "vault.duplicate": [{ id: string }, ItemDetail];
  /** Deletes every item in the trash for good; returns how many. */
  "vault.emptyTrash": [Empty, number];
  /** The item types a new item can have (login, card, note, ...). */
  "vault.templates": [Empty, Template[]];
  "totp.code": [{ id: string }, TotpCode];
  /** E-03: the visible part of the active tab, for reading a TOTP QR code in the popup. A PNG data URL. */
  "totp.capture": [Empty, string];
  /** 07 §4.4 "Generieren und speichern": a new login for the active tab's site with this password, saved at once. */
  "gen.save": [{ password: string; page: PageRef }, ItemDetail];
  /** E-03: stores a checked `otpauth://` URI as the item's TOTP field. */
  "totp.add": [{ id: string; uri: string }, ItemDetail];
  "devices.list": [Empty, Device[]];
  /** A new name for this device, signed into the account chain (SCR-10); a device names only itself. */
  "devices.rename": [{ name: string }, null];
  /** The devices that can stay when `removing` is revoked, or when the keys are rotated (`null`), for the user to confirm (SCR-15). */
  "devices.stayPreview": [{ removing: string | null }, StayPreview];
  "devices.revoke": [{ id: string; wasUnlocked: WasUnlocked; stay: StayChoice; password: string }, ShownRevokeOutcome];
  "devices.rotation": [Empty, OpenRotation | null];
  /** Existing-device side of pairing: opens a session and returns the link for the new device. */
  "devices.startPairing": [Empty, PairingOffer];
  /** Waiting, or the new device's name and safety number to compare. */
  "devices.pairingStatus": [{ id: string }, PairingStatus];
  /** The user's answer to "do the safety numbers match?", confirmed with the master password. */
  "devices.confirmPairing": [{ id: string; matches: boolean; password: string }, Device];
  /** Change the master password (`08` §5). */
  "account.changePassword": [{ old: string; new: string }, null];
  /** The same if somebody else may know the old one: new keys come next (ADR 0830). */
  "account.changeKnownPassword": [{ old: string; new: string }, null];
  /** Whether the user wanted new keys with a password change and the account does not have them yet (ADR 0830). */
  "account.newKeysDue": [Empty, boolean];
  /** The emergency kit again, for printing (master password). */
  "account.kit": [{ password: string }, EmergencyKit & { checked: boolean; passwordSet?: number | undefined }];
  /** Key rotation on demand (R-02, `08` §4.8; master password): re-encrypts the vault. */
  "account.rotate": [{ stay: StayChoice; password: string }, RotationProgress];
  /** The new kit of the open rotation is printed or saved: finishes it (`rotation_end`). */
  "account.confirmRotationKit": [Empty, RotationProgress];
  "recovery.create": [{ password: string }, string];
  "recovery.remove": [{ password: string }, null];
  "recovery.status": [Empty, boolean];
  /** Whether a restored server no longer accepts the recovery code (SCR-20). */
  "recovery.lost": [Empty, boolean];
  /** The security log, newest first (E-04). */
  "account.securityLog": [Empty, SecurityEvent[]];
  /** Forgotten master password (R-01): `kit` null on a locked device, else the kit link of a new device. */
  "recovery.login": [{ code: string; newPassword: string; kit: string | null }, Status];
  "transfer.import": [{ kind: ImportKind; data: string; password: string }, ImportOutcome];
  /** `master` proves that the user asks; `password` seals the file. */
  "transfer.export": [{ master: string; password: string }, ExportOutcome];
  "settings.get": [Empty, Settings];
  "settings.set": [{ settings: Settings }, Settings];
  "health.report": [Empty, ShownHealth];
  "diag.check": [Empty, DiagResult[]];
  "sync.state": [Empty, SyncState];
  /** What the status alone does not tell (ADR 0805, 0808). */
  "app.concerns": [Empty, Concerns];
  "sync.now": [Empty, SyncReport];
  /** After the server was restored from a backup (SCR-20): the devices it waits for and whether this one keeps something to itself (ADR 0838), or whether this device was left behind. */
  "restored.look": [Empty, { phase: RestorePhase | null; keeps: boolean; late: ReanchorPreview | null }];
  /** The user has confirmed that no device is missing except the `lost` ones; `headSeq` as shown. */
  "restored.finish": [{ headSeq: number; lost: string[] }, null];
  /** This device joins the others again and brings its changes along; the number of items. */
  "restored.bringOver": [{ password: string }, number];
  /** A page copied a secret; the background clears the clipboard after the set time. The clear time (epoch ms), or null when clearing is off. */
  "clipboard.copied": [Empty, { until: number | null }];
  "setup.invite": [{ link: string }, InviteInfo & { sigilSvg: string }];
  "setup.create": [{ link: string; password: string }, EmergencyKit];
  "setup.kitStored": [Empty, null];
  /** New-device side of pairing: joins with the code the existing device shows; returns the safety number. */
  "setup.pair": [{ link: string }, PairingSession];
  /** The user's answer on the new device to "do the safety numbers match?". */
  "setup.confirmPair": [{ id: string; matches: boolean }, Status];
  /** A passphrase suggestion for the master password (07 §4.1). */
  "setup.suggest": [Empty, string];
  /** A random password (07 §4.4); nothing is stored. */
  "gen.password": [{ options: PasswordOptions }, string];
  /** A passphrase from the EFF large word list (07 §4.4); nothing is stored. */
  "gen.passphrase": [{ options: PassphraseOptions }, string];
  /** A user name: random word, plus address or catch-all (07 §4.4). */
  "gen.username": [{ options: UsernameOptions }, string];
  /** Passwords and passphrases generated while unlocked, newest first;
   * kept by the client in memory until it locks (E-07). */
  "gen.history": [Empty, GeneratedValue[]];
  /** Generates a password, fills it into the active tab's new-password fields and saves it as a new login at once (07 §4.4). */
  "gen.fillAndSave": [{ options: PasswordOptions; page: PageRef }, GenerateFillResult];
  "mode.set": [{ mode: ExtMode }, null];
  /** The server address entered in the settings (no secret), or null. */
  "server.get": [Empty, string | null];
  /** Stores a server address; answers its checked form. */
  "server.set": [{ serverUrl: string }, string];
  /**
   * Signs in to an existing account on this new device (E-01 sprint): the
   * kit login of 08 §7.2 with the master password. `secret` is the kit
   * link (`passreach:kit?…`) or the Account Secret Key in text form.
   */
  "account.login": [{ serverUrl: string; secret: string; password: string }, Status];
  "save.answer": [{ id: string; answer: "save" | "notNow" | "never" }, null];
  /**
   * The capture content script (E-06): a login submitted in this frame.
   * An empty password is a username step (carried to the next step). The
   * answer is always null: nothing the page sees depends on the vault.
   */
  "save.capture": [{ username: string | null; password: string; current: string | null }, null];
  /** The popup's save card with the user's edits (09 §6.2): username and, for a new login, the name. */
  "save.edit": [{ id: string; username: string | null }, null];
  "demo.reset": [{ scenario: DemoScenario; extraItems: number }, Status];
  "demo.trust": [{ trust: TrustState }, Status];
  /** Demo switch: adds an item of which no version can be read. */
  "demo.unreadable": [Record<string, never>, null];
  "demo.connection": [{ connection: Connection }, Status];
  "demo.page": [{ url: string | null }, null];
  /** Demo switch: a login submitted on `url`, as E-05's content script will report it. */
  "demo.capture": [{ url: string; username: string; password: string }, null];
  "fill.item": [{ id: string; confirm: FillConfirm; page: PageRef; frameOrigin?: string; anyForm?: boolean }, FillResult];
  /** What the popup's question must say before `fill.item`: the item against the page, or against one frame of it. */
  "fill.relation": [{ id: string; page: PageRef; frameOrigin?: string }, PageRelation];
  /** "Fill and remember for this site" (E-03): adds the active tab's origin to a Related item. The page's host. */
  "fill.remember": [{ id: string; page: PageRef }, { host: string }];
  /** The passkey bridge (E-09): a page called navigator.credentials; answers once the user chose. */
  "passkey.request": [PasskeyAsk, PasskeyOutcome];
  /** The page aborted its call (AbortSignal): the tab's dialog closes. */
  "passkey.abort": [Empty, null];
  /** The choice dialog loads its ceremony. */
  "passkey.pending": [{ id: string }, PasskeyPending];
  /** The user's choice; "passreach" runs the ceremony (password only when UV is required). */
  "passkey.decide": [{ id: string; choice: "passreach" | "browser" | "cancel"; credentialId: string | null; itemId: string | null; replace: string[]; password: string | null }, null];
  /** Whether websites are offered PassReach for passkeys (needs access to all https sites). */
  "passkeys.get": [Empty, { on: boolean; granted: boolean }];
  "passkeys.set": [{ on: boolean }, { on: boolean; granted: boolean }];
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
export type Push = { kind: "status"; status: ShownStatus } | { kind: "items" };

// --- Parameter checks ----------------------------------------------------------
// The background trusts no field of a message. Each parser returns the
// parameters with exactly the expected keys, or undefined. Structured
// values (filters, settings, trust states) are checked once more, fully,
// when the WASM boundary deserializes them (ADR 0575).

type Parser<T> = (raw: Record<string, unknown>) => T | undefined;

const MAX_TEXT = 4096;
/** Largest import file; it travels as base64 like an attachment (below). */
export const MAX_IMPORT_BYTES = 32 * 1024 * 1024;
const MAX_IMPORT_B64 = Math.ceil(MAX_IMPORT_BYTES / 3) * 4;

/**
 * The largest attachment the extension sends through runtime messages
 * (base64 grows it by a third; Chromium caps one message at 64 MiB). The
 * CLI takes files up to the protocol's 100 MiB.
 */
export const MAX_ATTACHMENT_BYTES = 40 * 1024 * 1024;
const MAX_ATTACHMENT_B64 = Math.ceil(MAX_ATTACHMENT_BYTES / 3) * 4;

function attachmentRef(r: Record<string, unknown>): { id: string; attachment: string } | undefined {
  const item = id(r);
  const att = text(r["attachment"], 32);
  return item === undefined || att === undefined || !/^[0-9a-f]{32}$/.test(att) ? undefined : { id: item.id, attachment: att };
}

/** Longest device name in UTF-8 bytes (`DeviceCert.name`, spec/cddl/10-account.cddl). */
export const DEVICE_NAME_BYTES = 64;

/**
 * Characters a device name must not contain (spec/protocol.md 5.2, rule device-name-text): control characters, line
 * separators and bidirectional formatting characters.
 */
// eslint-disable-next-line no-control-regex -- refusing control characters is the point
const DEVICE_NAME_REFUSED = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u;

/** Whether `name` can be a device's name: not blank, at most 64 bytes, no refused characters. */
export function isDeviceName(name: string): boolean {
  const n = name.trim();
  return n !== "" && new TextEncoder().encode(n).length <= DEVICE_NAME_BYTES && !DEVICE_NAME_REFUSED.test(n);
}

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

function nonNegativeInt(v: unknown): number | undefined {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= Number.MAX_SAFE_INTEGER ? v : undefined;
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

const passwords = fields(["old", "new"], (r) => {
  const old = text(r["old"]);
  const next = text(r["new"]);
  return old === undefined || next === undefined ? undefined : { old, new: next };
});

function struct<K extends string>(key: K) {
  return fields([key], (raw) => {
    const value = plainObject(raw[key]);
    return value === undefined ? undefined : ({ [key]: value } as unknown as Record<K, never>);
  });
}

const password = fields(["password"], (r) => {
  const p = text(r["password"]);
  return p === undefined ? undefined : { password: p };
});

/** The devices the user confirmed (at most 64, `spec/protocol.md` §5.6); the core checks them against the chain. */
function stayChoice(v: unknown): StayChoice | undefined {
  const raw = plainObject(v);
  if (raw === undefined) return undefined;
  return fields(["headSeq", "remaining"], (r) => {
    const headSeq = r["headSeq"];
    const list = r["remaining"];
    if (typeof headSeq !== "number" || !Number.isSafeInteger(headSeq) || headSeq < 0) return undefined;
    if (!Array.isArray(list) || list.length > 64) return undefined;
    const remaining = list.map((d) => text(d, 64));
    return remaining.every((d): d is string => d !== undefined && d !== "") ? { headSeq, remaining } : undefined;
  })(raw);
}

/** An http(s) origin exactly as `URL` serialises it. */
function webOrigin(v: unknown): string | undefined {
  const o = text(v, 512);
  if (o === undefined) return undefined;
  try {
    const u = new URL(o);
    return (u.protocol === "https:" || u.protocol === "http:") && u.origin === o ? o : undefined;
  } catch {
    return undefined;
  }
}

function pageRef(v: unknown): PageRef | undefined {
  const r = plainObject(v);
  if (r === undefined || Object.keys(r).length !== 2) return undefined;
  const origin = webOrigin(r["origin"]);
  const tabId = r["tabId"] === null ? null : nonNegativeInt(r["tabId"]);
  return origin === undefined || tabId === undefined ? undefined : { origin, tabId };
}

/** `id` and `page`, and those of `optional` that are present. */
const aboutPage = (raw: Record<string, unknown>, more: readonly string[], optional: readonly string[]) =>
  fields(["id", "page", ...more, ...optional.filter((k) => k in raw)], (r) => {
    const item = id(r);
    const page = pageRef(r["page"]);
    const frameOrigin = "frameOrigin" in r ? webOrigin(r["frameOrigin"]) : null;
    if (item === undefined || page === undefined || frameOrigin === undefined) return undefined;
    return { id: item.id, page, ...(frameOrigin === null ? {} : { frameOrigin }) };
  })(raw);

interface Entry<K extends Kind> {
  parse: Parser<Params<K>>;
  /** The sender kinds allowed to send this request (the allow-table). */
  from: readonly SenderKind[];
}

const PAGES: readonly SenderKind[] = ["popup", "vault", "setup", "passkey"];
const UNLOCKERS: readonly SenderKind[] = ["popup", "vault", "passkey"];

const B64U = /^[A-Za-z0-9_-]*$/;
function b64uText(v: unknown, max: number): string | undefined {
  const t = text(v, max);
  return t !== undefined && B64U.test(t) ? t : undefined;
}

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
  activity: { parse: none, from: ["popup", "vault", "setup", "passkey"] },
  "access.confirm": { parse: fields(["password"], password), from: ["popup", "vault"] },
  "popup.open": { parse: none, from: ["popup"] },
  // The popup lists the "Codes" view of its chip (09 §6.2).
  "vault.list": { parse: struct("filter"), from: ["popup", "vault"] },
  "vault.search": {
    parse: fields(["query", "filter"], (r) => {
      const query = text(r["query"], 512);
      const filter = r["filter"] === null ? null : plainObject(r["filter"]);
      return query === undefined || filter === undefined ? undefined : { query, filter: filter as unknown as ListFilter | null };
    }),
    from: ["popup", "vault"],
  },
  "vault.tagged": { parse: fields(["prefix"], (r) => { const p = text(r["prefix"], 256); return p === undefined ? undefined : { prefix: p }; }), from: ["popup", "vault"] },
  "vault.get": { parse: fields(["id"], id), from: ["popup", "vault"] },
  "vault.reveal": { parse: struct("handle"), from: ["popup", "vault"] },
  "vault.tags": { parse: none, from: ["vault"] },
  "templates.list": { parse: none, from: ["vault"] },
  "vault.history": { parse: fields(["id"], id), from: ["vault"] },
  "vault.favorite": {
    parse: fields(["id", "favorite"], (r) => {
      const item = id(r);
      return item === undefined || typeof r["favorite"] !== "boolean" ? undefined : { id: item.id, favorite: r["favorite"] };
    }),
    from: ["vault"],
  },
  "vault.create": { parse: struct("draft"), from: ["vault"] },
  "vault.update": {
    parse: fields(["id", "revision", "draft"], (r) => {
      const item = id(r);
      const revision = nonNegativeInt(r["revision"]);
      const draft = plainObject(r["draft"]);
      return item === undefined || revision === undefined || draft === undefined ? undefined : { id: item.id, revision, draft: draft as unknown as ItemDraft };
    }),
    from: ["vault"],
  },
  "vault.restoreRevision": {
    parse: fields(["id", "revision"], (r) => {
      const item = id(r);
      const revision = nonNegativeInt(r["revision"]);
      return item === undefined || revision === undefined ? undefined : { id: item.id, revision };
    }),
    from: ["vault"],
  },
  "vault.addAttachment": {
    parse: fields(["id", "name", "data"], (r) => {
      const item = id(r);
      const name = text(r["name"], 255);
      const data = text(r["data"], MAX_ATTACHMENT_B64);
      return item === undefined || name === undefined || name.trim() === "" || data === undefined ? undefined : { id: item.id, name, data };
    }),
    from: ["vault"],
  },
  "vault.attachment": { parse: fields(["id", "attachment"], attachmentRef), from: ["vault"] },
  "vault.removeAttachment": { parse: fields(["id", "attachment"], attachmentRef), from: ["vault"] },
  "vault.conflicts": { parse: none, from: ["vault"] },
  "vault.resolveConflict": {
    parse: fields(["id", "conflict", "resolution"], (r) => {
      const item = id(r);
      const conflict = text(r["conflict"], 16);
      const resolution = r["resolution"];
      return item === undefined || conflict === undefined || !/^[0-9a-f]{16}$/.test(conflict) || (resolution !== "keepCurrent" && resolution !== "useOther") ? undefined : { id: item.id, conflict, resolution };
    }),
    from: ["vault"],
  },
  "vault.trash": { parse: fields(["id"], id), from: ["vault"] },
  "vault.restore": { parse: fields(["id"], id), from: ["vault"] },
  "vault.deleteForever": { parse: fields(["id"], id), from: ["vault"] },
  "vault.archive": {
    parse: fields(["id", "archived"], (r) => {
      const item = id(r);
      return item === undefined || typeof r["archived"] !== "boolean" ? undefined : { id: item.id, archived: r["archived"] };
    }),
    from: ["vault"],
  },
  "vault.duplicate": { parse: fields(["id"], id), from: ["vault"] },
  "vault.emptyTrash": { parse: none, from: ["vault"] },
  "vault.templates": { parse: none, from: ["vault"] },
  "totp.code": { parse: fields(["id"], id), from: ["popup", "vault"] },
  "totp.capture": { parse: none, from: ["popup"] },
  // The site comes from the active tab, never from the popup; `page` only
  // says which one the user saw, and another one is refused.
  "gen.save": {
    parse: fields(["password", "page"], (r) => {
      const pw = text(r["password"]);
      const page = pageRef(r["page"]);
      return pw === undefined || page === undefined ? undefined : { password: pw, page };
    }),
    from: ["popup"],
  },
  "totp.add": {
    parse: fields(["id", "uri"], (r) => {
      const i = id(r);
      const uri = text(r["uri"], 2048);
      return i === undefined || uri === undefined || !uri.startsWith("otpauth://") ? undefined : { id: i.id, uri };
    }),
    from: ["popup"],
  },
  "devices.list": { parse: none, from: ["vault"] },
  "devices.rename": {
    parse: fields(["name"], (r) => {
      const name = text(r["name"], DEVICE_NAME_BYTES);
      return name === undefined || !isDeviceName(name) ? undefined : { name };
    }),
    from: ["vault"],
  },
  "devices.stayPreview": {
    parse: fields(["removing"], (r) => {
      const removing = r["removing"] === null ? null : text(r["removing"], 64);
      return removing === undefined || removing === "" ? undefined : { removing };
    }),
    from: ["vault"],
  },
  "devices.revoke": {
    parse: fields(["id", "wasUnlocked", "stay", "password"], (r) => {
      const item = id(r);
      const was = oneOf(r["wasUnlocked"], ["no", "yes", "unsure"] as const);
      const password = text(r["password"]);
      const stay = stayChoice(r["stay"]);
      return item === undefined || was === undefined || stay === undefined || password === undefined ? undefined : { id: item.id, wasUnlocked: was, stay, password };
    }),
    from: ["vault"],
  },
  "devices.rotation": { parse: none, from: ["vault"] },
  "devices.startPairing": { parse: none, from: ["vault"] },
  "devices.pairingStatus": { parse: fields(["id"], id), from: ["vault"] },
  "devices.confirmPairing": {
    parse: fields(["id", "matches", "password"], (r) => {
      const item = id(r);
      const matches = r["matches"];
      const password = text(r["password"]);
      return item === undefined || typeof matches !== "boolean" || password === undefined ? undefined : { id: item.id, matches, password };
    }),
    from: ["vault"],
  },
  "account.changePassword": { parse: passwords, from: ["vault"] },
  "account.changeKnownPassword": { parse: passwords, from: ["vault"] },
  "account.newKeysDue": { parse: none, from: ["vault"] },
  "account.kit": { parse: password, from: ["vault"] },
  "account.rotate": {
    parse: fields(["stay", "password"], (r) => {
      const stay = stayChoice(r["stay"]);
      const pw = text(r["password"]);
      return stay === undefined || pw === undefined ? undefined : { stay, password: pw };
    }),
    from: ["vault"],
  },
  "account.confirmRotationKit": { parse: none, from: ["vault"] },
  "recovery.create": { parse: password, from: ["vault"] },
  "recovery.remove": { parse: password, from: ["vault"] },
  "recovery.status": { parse: none, from: ["vault"] },
  "recovery.lost": { parse: none, from: ["vault"] },
  "account.securityLog": { parse: none, from: ["vault"] },
  "recovery.login": {
    parse: fields(["code", "newPassword", "kit"], (r) => {
      const code = text(r["code"], 256);
      const newPassword = text(r["newPassword"]);
      const kit = r["kit"] === null ? null : text(r["kit"], 4096);
      return code === undefined || newPassword === undefined || kit === undefined ? undefined : { code, newPassword, kit };
    }),
    from: PAGES,
  },
  "transfer.import": {
    parse: fields(["kind", "data", "password"], (r) => {
      const kind = oneOf(r["kind"], ["bitwarden", "csv", "passreach"] as const);
      const data = text(r["data"], MAX_IMPORT_B64);
      const pw = text(r["password"]);
      return kind === undefined || data === undefined || pw === undefined ? undefined : { kind, data, password: pw };
    }),
    from: ["vault"],
  },
  "transfer.export": {
    parse: fields(["master", "password"], (r) => {
      const master = text(r["master"]);
      const pw = text(r["password"]);
      return master === undefined || pw === undefined ? undefined : { master, password: pw };
    }),
    from: ["vault"],
  },
  "settings.get": { parse: none, from: ["vault"] },
  "settings.set": { parse: struct("settings"), from: ["vault"] },
  "health.report": { parse: none, from: ["vault"] },
  "diag.check": { parse: none, from: ["popup", "vault"] },
  "sync.state": { parse: none, from: ["vault"] },
  "app.concerns": { parse: none, from: ["popup", "vault"] },
  "sync.now": { parse: none, from: ["popup", "vault"] },
  "restored.look": { parse: none, from: ["vault"] },
  "restored.finish": {
    parse: fields(["headSeq", "lost"], (r) => {
      const c = stayChoice({ headSeq: r["headSeq"], remaining: r["lost"] });
      return c === undefined ? undefined : { headSeq: c.headSeq, lost: c.remaining };
    }),
    from: ["vault"],
  },
  "restored.bringOver": { parse: password, from: ["vault"] },
  "clipboard.copied": { parse: none, from: ["popup", "vault"] },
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
  "setup.pair": { parse: fields(["link"], (r) => { const l = text(r["link"], 2048); return l === undefined ? undefined : { link: l }; }), from: ["setup"] },
  "setup.confirmPair": {
    parse: fields(["id", "matches"], (r) => {
      const item = id(r);
      const matches = r["matches"];
      return item === undefined || typeof matches !== "boolean" ? undefined : { id: item.id, matches };
    }),
    from: ["setup"],
  },
  "setup.suggest": { parse: none, from: ["setup"] },
  // The options are checked fully at the WASM boundary and by pr-gen.
  "gen.password": { parse: struct("options"), from: ["popup", "vault"] },
  "gen.passphrase": { parse: struct("options"), from: ["popup", "vault"] },
  "gen.username": { parse: struct("options"), from: ["popup", "vault"] },
  "gen.history": { parse: none, from: ["popup", "vault"] },
  // Only the popup: it acts on the active tab, after the user's click.
  "gen.fillAndSave": {
    parse: fields(["options", "page"], (r) => {
      const options = plainObject(r["options"]);
      const page = pageRef(r["page"]);
      return options === undefined || page === undefined ? undefined : { options: options as unknown as PasswordOptions, page };
    }),
    from: ["popup"],
  },
  "mode.set": {
    parse: fields(["mode"], (r) => {
      const mode = oneOf(r["mode"], ["comfort", "strict"] as const);
      return mode === undefined ? undefined : { mode };
    }),
    from: ["setup", "vault"],
  },
  "server.get": { parse: none, from: ["setup", "vault"] },
  "server.set": { parse: fields(["serverUrl"], (r) => { const u = text(r["serverUrl"], 2048); return u === undefined ? undefined : { serverUrl: u }; }), from: ["setup", "vault"] },
  "account.login": {
    parse: fields(["serverUrl", "secret", "password"], (r) => {
      const serverUrl = text(r["serverUrl"], 2048);
      const secret = text(r["secret"], 4096);
      const pw = text(r["password"]);
      return serverUrl === undefined || secret === undefined || pw === undefined ? undefined : { serverUrl, secret, password: pw };
    }),
    from: ["setup", "vault"],
  },
  // Answers come only from the popup, the one place the card shows.
  "save.answer": {
    parse: fields(["id", "answer"], (r) => {
      const item = id(r);
      const answer = oneOf(r["answer"], ["save", "notNow", "never"] as const);
      return item === undefined || answer === undefined ? undefined : { id: item.id, answer };
    }),
    from: ["popup"],
  },
  // Only content scripts report submissions; the background takes the
  // origin from the sender (top frame only), never from the message.
  "save.capture": {
    parse: fields(["username", "password", "current"], (r) => {
      const username = r["username"] === null ? null : text(r["username"], 512);
      const pw = text(r["password"], 1024);
      const current = r["current"] === null ? null : text(r["current"], 1024);
      return username === undefined || pw === undefined || current === undefined ? undefined : { username, password: pw, current };
    }),
    from: ["content"],
  },
  "save.edit": {
    parse: fields(["id", "username"], (r) => {
      const item = id(r);
      const username = r["username"] === null ? null : text(r["username"], 512);
      return item === undefined || username === undefined ? undefined : { id: item.id, username };
    }),
    from: ["popup"],
  },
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
  "demo.unreadable": { parse: none, from: ["vault"] },
  "demo.connection": {
    parse: fields(["connection"], (r) => {
      const c = oneOf(r["connection"], ["online", "offline", "syncing"] as const);
      return c === undefined ? undefined : { connection: c };
    }),
    from: ["vault"],
  },
  // The origin comes from the active tab; `page` only says which one the
  // user saw, and another one is refused (ADR 0715).
  "fill.remember": { parse: (raw) => aboutPage(raw, [], []), from: ["popup"] },
  "fill.relation": { parse: (raw) => aboutPage(raw, [], ["frameOrigin"]), from: ["popup"] },
  "fill.item": {
    parse: (raw) => {
      const about = aboutPage(raw, ["confirm"], ["frameOrigin", "anyForm"]);
      const confirm = oneOf(raw["confirm"], ["none", "related", "unrelated"] as const);
      const anyForm = raw["anyForm"] ?? false;
      if (about === undefined || confirm === undefined || typeof anyForm !== "boolean") return undefined;
      return { ...about, confirm, ...(anyForm ? { anyForm } : {}) };
    },
    from: ["popup"],
  },
  // Content scripts only; the origin is the sender's, never the message's.
  "passkey.request": {
    parse: fields(["op", "rpId", "rpName", "userName", "userHandle", "challenge", "uv", "credentials", "algs"], (r) => {
      const op = oneOf(r["op"], ["create", "get"] as const);
      const rpId = r["rpId"] === null ? null : text(r["rpId"], 253);
      const rpName = text(r["rpName"], 256);
      const userName = text(r["userName"], 256);
      const userHandle = b64uText(r["userHandle"], 128);
      const challenge = b64uText(r["challenge"], 1024);
      const uv = oneOf(r["uv"], ["required", "preferred", "discouraged"] as const);
      const creds = r["credentials"];
      const algs = r["algs"];
      if (op === undefined || rpId === undefined || rpName === undefined || userName === undefined || userHandle === undefined || challenge === undefined || uv === undefined) return undefined;
      if (!Array.isArray(creds) || creds.length > 64 || !Array.isArray(algs) || algs.length > 16) return undefined;
      const credentials = creds.map((c) => b64uText(c, 1400));
      if (credentials.some((c) => c === undefined)) return undefined;
      if (!algs.every((a) => typeof a === "number" && Number.isInteger(a))) return undefined;
      return { op, rpId, rpName, userName, userHandle, challenge, uv, credentials: credentials as string[], algs: algs as number[] };
    }),
    from: ["content"],
  },
  "passkey.abort": { parse: none, from: ["content"] },
  "passkey.pending": { parse: fields(["id"], (r) => id(r)), from: ["passkey"] },
  "passkeys.get": { parse: none, from: ["vault"] },
  "passkeys.set": {
    parse: fields(["on"], (r) => (typeof r["on"] === "boolean" ? { on: r["on"] } : undefined)),
    from: ["vault"],
  },
  "passkey.decide": {
    parse: fields(["id", "choice", "credentialId", "itemId", "replace", "password"], (r) => {
      const item = id(r);
      const choice = oneOf(r["choice"], ["passreach", "browser", "cancel"] as const);
      const credentialId = r["credentialId"] === null ? null : b64uText(r["credentialId"], 1400);
      const itemId = r["itemId"] === null ? null : text(r["itemId"], 128);
      const pw = r["password"] === null ? null : text(r["password"]);
      // create: the stored passkeys the user agreed to replace.
      const listed = r["replace"];
      if (!Array.isArray(listed) || listed.length > 64) return undefined;
      const replace = listed.map((c) => b64uText(c, 1400));
      if (replace.some((c) => c === undefined)) return undefined;
      return item === undefined || choice === undefined || credentialId === undefined || itemId === undefined || pw === undefined ? undefined : { id: item.id, choice, credentialId, itemId, replace: replace as string[], password: pw };
    }),
    from: ["passkey"],
  },
  "demo.page": {
    parse: fields(["url"], (r) => {
      if (r["url"] === null) return { url: null };
      const url = text(r["url"], 2048);
      return url === undefined ? undefined : { url };
    }),
    from: ["vault"],
  },
  "demo.capture": {
    parse: fields(["url", "username", "password"], (r) => {
      const url = text(r["url"], 2048);
      const username = text(r["username"], 512);
      const pw = text(r["password"]);
      return url === undefined || username === undefined || pw === undefined ? undefined : { url, username, password: pw };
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
