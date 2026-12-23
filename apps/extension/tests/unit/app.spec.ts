// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Unit tests of the page-side helpers and of the build's manifests.

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { CSP, manifest } from "../../build/manifest.mjs";
import { groupSteps } from "../../src/app/diag";
import { greetingId } from "../../src/app/greeting";
import { homeSealShape } from "../../src/app/homeSeal";
import { threadState } from "../../src/app/state";
import { APP_IDS } from "../../src/app/texts";
import type { Status } from "../../src/shared/core";

const here = dirname(fileURLToPath(import.meta.url));
const i18n = resolve(here, "../../../../i18n");

function ids(lang: string): Set<string> {
  const dir = join(i18n, lang);
  const out = new Set<string>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".ftl"))) {
    let message = "";
    for (const line of readFileSync(join(dir, f), "utf8").split("\n")) {
      const m = /^([a-zA-Z][a-zA-Z0-9-]*) =/.exec(line);
      if (m !== null) {
        message = m[1] ?? "";
        out.add(message);
        continue;
      }
      // Attributes (`id.attr`) of the message above.
      const a = /^\s+\.([a-z][a-z0-9-]*) =/.exec(line);
      if (a !== null && message !== "") out.add(`${message}.${a[1] ?? ""}`);
      else if (!/^\s/.test(line)) message = "";
    }
  }
  return out;
}

test("every text id of the pages is in i18n/ in German and English", () => {
  for (const lang of ["de", "en"]) {
    const have = ids(lang);
    expect(APP_IDS.filter((id) => !have.has(id)), lang).toEqual([]);
  }
});

const status = (s: Partial<Status>): Status => ({ lock: "unlocked", account: undefined, trust: { kind: "ok" }, connection: "online", pendingWrites: 0, conflicts: 0, ...s });

test("the status thread shows the true state (09 §6.6)", () => {
  expect(threadState(status({}))).toEqual({ kind: "connected" });
  expect(threadState(status({ pendingWrites: 3 }))).toEqual({ kind: "pending", count: 3 });
  expect(threadState(status({ connection: "offline", pendingWrites: 3 }))).toEqual({ kind: "offline", count: 3 });
  expect(threadState(status({ connection: "offline" }))).toEqual({ kind: "offline" });
  expect(threadState(status({ conflicts: 2, pendingWrites: 1 }))).toEqual({ kind: "conflicts", count: 2 });
  expect(threadState(status({ trust: { kind: "serverIdentityMismatch" }, connection: "offline" }))).toEqual({ kind: "untrusted" });
  expect(threadState(status({ trust: { kind: "serverUntrusted", reason: "rollback" } }))).toEqual({ kind: "untrusted" });
  // Not the server's fault (ADR 0799, 0807).
  expect(threadState(status({ trust: { kind: "grantRejected" } }))).toEqual({ kind: "noKeys" });
  expect(threadState(status({ trust: { kind: "serverUntrusted", reason: "deviceRemoved" }, pendingWrites: 1 }))).toEqual({ kind: "removed" });
  expect(threadState(status({ trust: { kind: "serverUntrusted", reason: "commitAfterRevoke" } }))).toEqual({ kind: "untrusted" });
  expect(threadState(status({ trust: { kind: "restoring" }, pendingWrites: 2, conflicts: 1 }))).toEqual({ kind: "restoring", count: 2 });
  expect(threadState(status({ trust: { kind: "restoring" }, connection: "offline" }))).toEqual({ kind: "offline" });
  expect(threadState(status({ trust: { kind: "serverBehind" }, pendingWrites: 2 }))).toEqual({ kind: "behind" });
  expect(threadState(status({ lock: "locked", trust: { kind: "serverIdentityMismatch" } }))).toEqual({ kind: "locked" });
  expect(threadState(status({ lock: "noAccount" }))).toEqual({ kind: "noAccount" });
});

test("the greeting follows the hour", () => {
  expect([0, 4, 5, 10, 11, 17, 18, 22, 23].map(greetingId)).toEqual([
    "lock-greeting-night",
    "lock-greeting-night",
    "lock-greeting-morning",
    "lock-greeting-morning",
    "lock-greeting-day",
    "lock-greeting-day",
    "lock-greeting-evening",
    "lock-greeting-evening",
    "lock-greeting-night",
  ]);
});

test("the diagnosis shows the five observable steps; a failure wins over skips", () => {
  const ok = { kind: "ok" } as const;
  const shown = groupSteps([
    { step: "dns", outcome: ok },
    { step: "tcp", outcome: { kind: "failed", error: { kind: "offline" } } },
    { step: "tls", outcome: { kind: "skipped" } },
    { step: "pqKex", outcome: { kind: "notObservable" } },
    { step: "serverIdentity", outcome: { kind: "skipped" } },
    { step: "auth", outcome: { kind: "skipped" } },
    { step: "vault", outcome: { kind: "skipped" } },
  ]);
  expect(shown).toEqual([
    { step: "diag-step-reachable", outcome: "failed", error: { kind: "offline" } },
    { step: "diag-step-secure", outcome: "skipped" },
    { step: "diag-step-identity", outcome: "skipped" },
    { step: "diag-step-login", outcome: "skipped" },
    { step: "diag-step-vault", outcome: "skipped" },
  ]);
});

const SEAL =
  '<svg xmlns="http://www.w3.org/2000/svg" width="96" height="96" viewBox="0 0 100 100"><rect width="100" height="100" rx="28" fill="#1B1815"/>' +
  '<path d="M16 16L33 16 M84 16L67 16" fill="none" stroke="#F2B03D" stroke-width="6" stroke-linecap="round"/>' +
  '<path d="M16 33A17 17 0 0 0 33 50" fill="none" stroke="#5FD4B3" stroke-width="6"/>' +
  '<circle cx="50" cy="50" r="5" fill="#1B1815" stroke="#5FD4B3"/><circle cx="16" cy="16" r="4" fill="#F2B03D"/></svg>';

test("the home seal's SVG becomes strokes and marks with their tone", () => {
  expect(homeSealShape(SEAL)).toEqual({
    strokeWidth: 6,
    strokes: [
      { d: "M16 16L33 16", tone: "brass" },
      { d: "M84 16L67 16", tone: "brass" },
      { d: "M16 33A17 17 0 0 0 33 50", tone: "patina" },
    ],
    marks: [
      { cx: 50, cy: 50, r: 5, tone: "patina", ring: true },
      { cx: 16, cy: 16, r: 4, tone: "brass", ring: false },
    ],
  });
});

test("a home seal SVG of another shape is refused, not half drawn", () => {
  expect(homeSealShape("<svg></svg>")).toBeUndefined();
  expect(homeSealShape(SEAL.replace("#F2B03D", "#123456"))).toBeUndefined();
  expect(homeSealShape(SEAL.replace("M16 16L33 16", "M16 16L33 16\" onload=\"x"))).toBeUndefined();
});

test.describe("manifests", () => {
  const version = { manifest: "1.2.3.1", name: "1.2.3-alpha.1" };
  const chromium = manifest("chromium", version) as Record<string, unknown>;
  const firefox = manifest("firefox", version) as Record<string, unknown>;

  test("E-12: dotted manifest version in both, the SemVer name only in Chromium", () => {
    expect(chromium["version"]).toBe("1.2.3.1");
    expect(firefox["version"]).toBe("1.2.3.1");
    expect(chromium["version_name"]).toBe("1.2.3-alpha.1");
    expect(firefox).not.toHaveProperty("version_name");
  });

  test("Chromium runs a module service worker, Firefox module background scripts", () => {
    expect(chromium["background"]).toEqual({ service_worker: "background.js", type: "module" });
    expect(firefox["background"]).toEqual({ scripts: ["background.js"], type: "module" });
    expect(chromium["side_panel"]).toEqual({ default_path: "vault.html?in=panel" });
    expect(firefox["sidebar_action"]).toMatchObject({ default_panel: "vault.html?in=panel" });
    expect(firefox["browser_specific_settings"]).toMatchObject({ gecko: { id: "passreach@passreach" } });
  });

  test("E-11: Firefox keeps every shortcut and adds one for the sidebar", () => {
    const ff = firefox["commands"] as Record<string, unknown>;
    expect(Object.keys(ff)).toEqual(expect.arrayContaining(Object.keys(chromium["commands"] as Record<string, unknown>)));
    expect(ff["_execute_sidebar_action"]).toBeDefined();
    expect(chromium["commands"]).not.toHaveProperty("_execute_sidebar_action");
    expect(firefox["sidebar_action"]).toMatchObject({ default_icon: { 16: "icons/locked-16.png" } });
  });

  test("the CSP allows the package itself and WASM, nothing remote", () => {
    for (const m of [chromium, firefox]) expect(m["content_security_policy"]).toEqual({ extension_pages: CSP });
    expect(CSP).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(CSP).toContain("object-src 'none'");
    expect(CSP).toContain("frame-ancestors 'none'");
    // E-01 sprint: the background reaches the user's server (https, or http on this machine).
    expect(CSP).toContain("connect-src 'self' https: http://localhost:* http://127.0.0.1:*;");
    expect(CSP.replace("connect-src 'self' https: http://localhost:* http://127.0.0.1:*;", "")).not.toMatch(/https?:|unsafe-inline|'unsafe-eval'|\*/);
  });

  test("no host permissions, no content scripts, nothing reachable from outside", () => {
    for (const m of [chromium, firefox]) {
      for (const key of ["host_permissions", "content_scripts", "web_accessible_resources", "externally_connectable"]) expect(m[key], key).toBeUndefined();
      // The server's origin is asked for at sign-in (E-01 sprint), all sites
      // when the user turns on Komfort's save offer (E-06); never at install.
      expect(m["optional_host_permissions"]).toEqual(["https://*/*", "http://*/*"]);
      expect(m["permissions"]).toEqual(expect.arrayContaining(["storage", "activeTab", "idle"]));
      // E-05 sprint cut: "scripting" injects fill.js on demand (with activeTab), still no host permissions.
      // E-03: "clipboardWrite" (both) and "offscreen" (Chromium) clear a copied secret after the set time.
      // E-05: "contextMenus" fills and generates from the right-click menu in page fields.
      expect((m["permissions"] as string[]).filter((p) => !["storage", "activeTab", "scripting", "idle", "sidePanel", "clipboardWrite", "offscreen", "contextMenus"].includes(p))).toEqual([]);
    }
  });
});
