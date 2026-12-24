// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Playwright fixture: one browser with the built extension per test, in the
// project's browser (ext-chromium, ext-firefox) and in the language and
// colour scheme the test asks for. Ports come from the PR_EXT_PORT block:
// Marionette on PR_EXT_PORT + 1 + worker, Firefox's debugger 1000 above.

import { test as base } from "@playwright/test";
import { launch, type BrowserName, type ExtDriver, type Locale, type Scheme } from "./driver";

export interface ExtOptions {
  extBrowser: BrowserName;
  extLocale: Locale;
  extScheme: Scheme;
  /** Comma-separated host names served by the test itself (sites.ts). */
  extSites: string;
  /** Comma-separated origin patterns the person allows when the extension asks (driver.ts, `allow`). */
  extAllow: string;
}

export function extPort(parallelIndex: number): number {
  const first = Number(process.env["PR_EXT_PORT"] ?? "4173");
  return first + 1 + (parallelIndex % 9);
}

export const test = base.extend<ExtOptions & { driver: ExtDriver }>({
  extBrowser: ["chromium", { option: true }],
  extLocale: ["de-DE", { option: true }],
  extScheme: ["dark", { option: true }],
  extSites: ["", { option: true }],
  extAllow: ["", { option: true }],
  driver: async ({ extBrowser, extLocale, extScheme, extSites, extAllow }, use, info) => {
    const driver = await launch(extBrowser, { locale: extLocale, scheme: extScheme, port: extPort(info.parallelIndex), ...(extSites === "" ? {} : { sites: extSites.split(",") }), ...(extAllow === "" ? {} : { allow: extAllow.split(",") }) });
    try {
      await use(driver);
    } finally {
      await driver.close();
    }
  },
});

export { expect } from "@playwright/test";
