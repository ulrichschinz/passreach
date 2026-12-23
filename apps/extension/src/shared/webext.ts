// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The part of the WebExtension API the extension uses, typed by hand (no
// @types package, no webextension-polyfill: 04 §6.2). Firefox provides
// `browser`, Chromium `chrome` (and `browser` from Chrome 148); both
// return Promises in Manifest V3.

/** What the browser says about the sender of a message (runtime.MessageSender). */
export interface MessageSender {
  id?: string;
  url?: string;
  origin?: string;
  frameId?: number;
  documentId?: string;
  tab?: { id?: number; url?: string; windowId?: number };
}

export interface Port {
  readonly name: string;
  readonly sender?: MessageSender;
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (message: unknown, port: Port) => void): void };
  onDisconnect: { addListener(cb: (port: Port) => void): void };
}

export interface Tab {
  id?: number;
  url?: string;
  active: boolean;
  windowId?: number;
}

interface StorageArea {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export interface WebExt {
  runtime: {
    id: string;
    getURL(path: string): string;
    sendMessage(message: unknown): Promise<unknown>;
    connect(info: { name: string }): Port;
    onMessage: {
      addListener(cb: (message: unknown, sender: MessageSender, sendResponse: (response: unknown) => void) => boolean | undefined): void;
    };
    onConnect: { addListener(cb: (port: Port) => void): void };
    onInstalled: { addListener(cb: (details: { reason: string }) => void): void };
    lastError?: { message?: string };
    /** Any extension API call resets the background's idle timer (ADR 0310); background/hold.ts uses this one. */
    getPlatformInfo(): Promise<unknown>;
  };
  /** The idle API: "locked" when the operating system locks the screen (absent in some test fakes). */
  idle?: {
    onStateChanged: { addListener(cb: (state: "active" | "idle" | "locked") => void): void };
  };
  /** Optional host permissions (the server's origin, asked for at sign-in). */
  permissions?: {
    request(p: { origins: string[] }): Promise<boolean>;
    contains(p: { origins: string[] }): Promise<boolean>;
    onAdded?: { addListener(cb: () => void): void };
    onRemoved?: { addListener(cb: () => void): void };
  };
  tabs: {
    query(info: { active?: boolean; lastFocusedWindow?: boolean; currentWindow?: boolean }): Promise<Tab[]>;
    create(info: { url: string; active?: boolean }): Promise<Tab>;
    sendMessage(tabId: number, message: unknown, options?: { frameId?: number }): Promise<unknown>;
    /** The visible part of the active tab as a data URL (activeTab: after the user opened the popup). */
    captureVisibleTab?(windowId?: number, options?: { format?: "png" | "jpeg" }): Promise<string>;
  };
  scripting?: {
    executeScript(injection: { target: { tabId: number; frameIds?: number[]; allFrames?: boolean }; files: string[] }): Promise<unknown[]>;
    /** One result per frame reached. */
    executeScript<T>(injection: { target: { tabId: number; frameIds?: number[]; allFrames?: boolean }; func: () => T }): Promise<{ frameId: number; result?: T }[]>;
    registerContentScripts?(scripts: { id: string; matches: string[]; js: string[]; allFrames?: boolean; runAt?: string; persistAcrossSessions?: boolean; world?: "ISOLATED" | "MAIN" }[]): Promise<void>;
    unregisterContentScripts?(filter?: { ids: string[] }): Promise<void>;
    getRegisteredContentScripts?(filter?: { ids: string[] }): Promise<{ id: string }[]>;
  };
  storage: { local: StorageArea; session: StorageArea };
  /** The toolbar button (both browsers in Manifest V3). */
  action: {
    setIcon(details: { path: Record<string, string> }): Promise<void>;
    setBadgeText(details: { text: string }): Promise<void>;
    setBadgeBackgroundColor(details: { color: string }): Promise<void>;
    setBadgeTextColor?(details: { color: string }): Promise<void>;
    setTitle(details: { title: string }): Promise<void>;
    /** Chromium 127+, Firefox: opens the popup (from a user gesture such as a menu click). */
    openPopup?(): Promise<void>;
  };
  /** Context menu entries (E-05: fill and generate from the right-click menu). Firefox also offers it as `contextMenus`. */
  contextMenus?: {
    create(props: { id: string; title?: string; contexts: string[]; type?: "normal" | "separator"; parentId?: string }, cb?: () => void): unknown;
    removeAll(): Promise<void>;
    onClicked: { addListener(cb: (info: { menuItemId: string | number; frameId?: number; editable?: boolean }, tab?: Tab) => void): void };
  };
  /** The address bar keyword (E-05: "pr" then a title to open the item). */
  omnibox?: {
    setDefaultSuggestion(s: { description: string }): void;
    onInputChanged: { addListener(cb: (text: string, suggest: (s: { content: string; description: string }[]) => void) => void): void };
    onInputEntered: { addListener(cb: (text: string, disposition: string) => void): void };
  };
  commands?: {
    onCommand: { addListener(cb: (command: string, tab?: Tab) => void): void };
    getAll(): Promise<{ name?: string; shortcut?: string }[]>;
    /** Firefox 137+: opens the add-on shortcut settings. */
    openShortcutSettings?(): Promise<void>;
  };
  sidePanel?: { open(info: { windowId: number }): Promise<void> };
  /** Small dialog windows (the passkey choice of E-09). */
  windows?: {
    create(info: { url: string; type?: "popup" | "normal"; width?: number; height?: number; focused?: boolean }): Promise<{ id?: number }>;
    remove(windowId: number): Promise<void>;
    onRemoved: { addListener(cb: (windowId: number) => void): void };
  };
  /** Firefox only. setIcon keeps the sidebar icon in step with the lock (E-11). */
  sidebarAction?: { open(): Promise<void>; setIcon?(details: { path: Record<string, string> }): Promise<void> };
}

/** The extension API of this context, or undefined outside an extension (pattern book over HTTP). */
export function webext(): WebExt | undefined {
  const g = globalThis as { browser?: Partial<WebExt>; chrome?: Partial<WebExt> };
  const api = g.browser ?? g.chrome;
  // Chromium defines `chrome` on every page; only extension contexts have runtime.id.
  return api?.runtime?.id === undefined ? undefined : (api as WebExt);
}

/** Like webext(), but a missing API is a programming error. */
export function requireWebext(): WebExt {
  const api = webext();
  if (api === undefined) throw new Error("not running as an extension");
  return api;
}
