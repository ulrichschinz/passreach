// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";
import type { ExtOptions } from "./tests/ext/fixture";

// PR_EXT_PORT lets several checkouts run the tests at once; the default is
// the port the preview server has always used. vite.config.ts reads the same
// variable, and the webServer below inherits it.
const port = process.env["PR_EXT_PORT"] ?? "4173";
if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
  throw new Error(`PR_EXT_PORT must be a TCP port number, got '${port}'`);
}
const baseURL = `http://127.0.0.1:${port}`;

// On macOS, Playwright's Firefox is started through a wrapper that gives it
// its own profile root (ADR 0008). `just ext-test` creates the wrapper with
// tools/playwright-firefox-macos/setup.sh; Linux needs nothing.
const here = dirname(fileURLToPath(import.meta.url));
const macFirefox = resolve(here, "../../target/playwright-firefox-macos/firefox");
const firefoxLaunch =
  process.platform === "darwin" && existsSync(macFirefox)
    ? { launchOptions: { executablePath: macFirefox } }
    : {};
if (process.platform === "darwin" && !existsSync(macFirefox)) {
  process.stderr.write(
    `warning: ${macFirefox} is missing; run tools/playwright-firefox-macos/setup.sh, ` +
      "otherwise Firefox may exit with 'Could not find profile folder.'\n",
  );
}

// The extension tests (tests/ext) start one browser per test with the built
// extension loaded; Firefox's debugger port comes from the PR_EXT_PORT
// block (PR_EXT_PORT + 1 … + 9), so at most nine workers.
export default defineConfig<ExtOptions>({
  // GitHub's runners have four cores; more browsers than that only time out.
  workers: process.env["CI"] ? 3 : 6,
  testDir: "tests",
  fullyParallel: true,
  forbidOnly: true,
  retries: 0,
  // "github" names the failed tests in the annotations of the run.
  reporter: process.env["CI"] ? [["list"], ["github"]] : "list",
  use: {
    baseURL,
    headless: true,
  },
  projects: [
    { name: "unit", testMatch: "unit/**/*.spec.ts" },
    { name: "chromium", testIgnore: ["ext/**", "unit/**"], use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", testIgnore: ["ext/**", "unit/**"], use: { ...devices["Desktop Firefox"], ...firefoxLaunch } },
    { name: "ext-chromium", testMatch: "ext/**/*.spec.ts", use: { extBrowser: "chromium" } },
    { name: "ext-firefox", testMatch: "ext/**/*.spec.ts", use: { extBrowser: "firefox" } },
  ],
  // Serves the already built dist/ directory; `just ext-test` builds first.
  webServer: {
    command: "npx vite preview",
    url: `${baseURL}/popup.html`,
    reuseExistingServer: false,
  },
});
