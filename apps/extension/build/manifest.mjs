// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The two manifests of the extension (work package E-00, ADR 0600):
// Chromium runs the background as a module service worker and has a side
// panel; Firefox runs it as a module event page (background.scripts) and
// has a sidebar. Everything else is shared, so the two cannot drift.

/**
 * Content Security Policy of every extension page and of the background.
 * Stricter than the plan's minimum (`script-src 'self' 'wasm-unsafe-eval'`):
 * nothing but the package itself may be loaded, sigils are data: images,
 * and no page of ours may be framed (ADR 0310 asks for frame-ancestors).
 */
import process from "node:process";

export const CSP = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "img-src 'self' data:",
  "style-src 'self'",
  "font-src 'self'",
  // The background talks to the user's server (E-01 sprint); http only on this machine.
  "connect-src 'self' https: http://localhost:* http://127.0.0.1:*",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

/** Permissions both browsers get. No host permissions at install. */
// "idle": lock when the operating system locks the screen (E-01, I-01).
// "clipboardWrite": clear a copied secret after the set time (E-03).
// "contextMenus": fill and generate from the right-click menu in page fields (E-05).
const PERMISSIONS = ["storage", "activeTab", "scripting", "idle", "clipboardWrite", "contextMenus"];
/**
 * The server's origin, asked for at sign-in (E-01 sprint) so the
 * background may reach the user's own server: any https origin, and plain
 * http only on this machine (the mock server). Komfort mode (07 §4.1
 * point 4) asks for all sites, https and http, so the capture content
 * script (E-06, save new logins) can notice submitted logins.
 */
const OPTIONAL_HOSTS = ["https://*/*", "http://*/*"];

/**
 * @param {"chromium" | "firefox"} browser
 * @param {{ manifest: string, name: string }} version the manifest version
 *   (dotted integers, tools/release/version.mjs) and the SemVer release version
 */
export function manifest(browser, version) {
  const real = process.env["PR_CLIENT"] === "real";
  /** @type {Record<string, unknown>} */
  const common = {
    manifest_version: 3,
    name: real ? "PassReach (alpha)" : "PassReach (pre-alpha, demo data)",
    short_name: "PassReach",
    version: version.manifest,
    description: real
      ? "Alpha build of the PassReach extension on the real client. Keys stay in memory; the vault locks when the browser closes."
      : "Pre-alpha build of the PassReach extension. It runs on built-in demo data and stores nothing.",
    // The logo (09 §5); the button starts as "locked", the background
    // switches it with the lock state (src/background/indicator.ts).
    icons: { 16: "icons/unlocked-16.png", 32: "icons/unlocked-32.png", 48: "icons/unlocked-48.png", 128: "icons/unlocked-128.png" },
    action: {
      default_title: "PassReach",
      default_popup: "popup.html",
      default_icon: { 16: "icons/locked-16.png", 32: "icons/locked-32.png", 48: "icons/locked-48.png" },
    },
    // Opening the popup by keyboard (07 §4.2: Ctrl+Shift+L / ⌘⇧L). The
    // browser may refuse a taken shortcut; the setup says so (07 §4.1).
    commands: {
      _execute_action: { suggested_key: { default: "Ctrl+Shift+L", mac: "Command+Shift+L" } },
      // E-05: fill the page's first Match (never Related or Unrelated: those
      // need the popup's confirmation). Alt+Shift+L, beside the popup's key;
      // the browser may refuse a taken one and the user can reassign it.
      "fill-login": { suggested_key: { default: "Alt+Shift+L", mac: "MacCtrl+Shift+L" }, description: "Fill the login for this page" },
      // E-05: the context menu's actions on the focused field. No default
      // keys (the browsers allow four suggested ones and most are taken);
      // the user assigns them in the browser's shortcut settings.
      "fill-username": { description: "Fill the username into the focused field" },
      "fill-password": { description: "Fill the password into the focused field" },
      "fill-otp": { description: "Fill the one-time code into the focused field" },
      "generate-password": { description: "Generate a password into the focused field" },
    },
    // Address bar: "pr" and a title opens the item (E-05, background/menus.ts).
    omnibox: { keyword: "pr" },
    content_security_policy: { extension_pages: CSP },
    optional_host_permissions: OPTIONAL_HOSTS,
    // Test builds only (PR_DEV_HOSTS=1): the local mock server without a
    // permission prompt, which a test cannot answer; all https sites for
    // the passkey bridge test (E-09, tests/ext/passkeys.spec.ts), and http
    // too, which together are what the capture script of Komfort mode needs.
    ...(process.env["PR_DEV_HOSTS"] === "1" ? { host_permissions: ["http://127.0.0.1/*", "https://*/*", "http://*/*"] } : {}),
    // No content scripts, no web-accessible resources, no external
    // messaging in E-00: nothing outside the extension can reach it.
    // E-05 sprint cut: the fill content script (fill.js) is injected on
    // demand through activeTab + scripting, never declared for all pages.
  };
  if (browser === "chromium") {
    return {
      ...common,
      minimum_chrome_version: "121",
      // Chromium shows this instead of the dotted version (E-12).
      version_name: version.name,
      // "offscreen": the document that clears the clipboard (background/clipboard.ts).
      permissions: [...PERMISSIONS, "sidePanel", "offscreen"],
      background: { service_worker: "background.js", type: "module" },
      side_panel: { default_path: "vault.html?in=panel" },
    };
  }
  return {
    ...common,
    // E-11: Firefox's equivalent of the side panel shortcut. No default
    // key (Firefox refuses taken ones silently); the user may assign one
    // under about:addons, Manage Extension Shortcuts.
    commands: {
      .../** @type {Record<string, unknown>} */ (common["commands"]),
      _execute_sidebar_action: { description: "Open the PassReach sidebar" },
    },
    permissions: PERMISSIONS,
    background: { scripts: ["background.js"], type: "module" },
    sidebar_action: {
      default_title: "PassReach",
      default_panel: "vault.html?in=panel",
      // The sidebar header and View > Sidebar show this icon; it starts
      // as "locked" like the button, the background switches it (indicator.ts).
      default_icon: { 16: "icons/locked-16.png", 32: "icons/locked-32.png" },
      open_at_install: false,
    },
    browser_specific_settings: {
      gecko: {
        id: "passreach@passreach",
        // 140 (ESR): data_collection_permissions, MV3 module event pages.
        strict_min_version: "140.0",
        data_collection_permissions: { required: ["none"] },
      },
      // Firefox for Android is a later stage (04 §6.4); its first version
      // with data_collection_permissions is 142.
      gecko_android: { strict_min_version: "142.0" },
    },
  };
}
