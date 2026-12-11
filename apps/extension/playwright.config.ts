// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";

const baseURL = "http://127.0.0.1:4173";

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

export default defineConfig({
  testDir: "tests",
  fullyParallel: true,
  forbidOnly: true,
  retries: 0,
  reporter: "list",
  use: {
    baseURL,
    headless: true,
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"], ...firefoxLaunch } },
  ],
  // Serves the already built dist/ directory; `just ext-test` builds first.
  webServer: {
    command: "npx vite preview",
    url: `${baseURL}/popup.html`,
    reuseExistingServer: false,
  },
});
