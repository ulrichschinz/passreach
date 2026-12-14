// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The fill detection smoke test (tests/fill-detect.spec.ts) on its own: it
// loads the T-03 pages from disk, so it needs no preview server and no port.
// Run: npx playwright test --config playwright.fill.config.ts

import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "tests",
  testMatch: "fill-detect.spec.ts",
  reporter: "list",
  workers: 4,
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], headless: true } }],
});
