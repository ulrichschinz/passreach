// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Starts Playwright's Chromium or Firefox with the F-03h test extension and
// the T-03 host mapping (browser-only, ADR 0200).

import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { chromium, firefox } from "playwright-core";
import { PORTS } from "./ports.mjs";
import { CHROMIUM_FLAG, firefoxLocalDomains } from "../../../tests/sites/serve.mjs";
import { Cdp } from "./cdp.mjs";
import { installTemporaryAddon } from "./firefox-rdp.mjs";

const repo = resolve(import.meta.dirname, "../../..");
const dist = resolve(import.meta.dirname, "../dist");
const RDP_PORT = PORTS.rdp;
/** Hostnames of the spike's own pages (sites/hosts), added to Firefox's local domains. */
const spikeHosts = () => readdirSync(resolve(import.meta.dirname, "../sites/hosts"));

export async function launchChromium({ headless = true } = {}) {
  const ext = join(dist, "chromium");
  // Inside the spike (gitignored), not the shared temp directory.
  const tmp = resolve(import.meta.dirname, "../.tmp");
  mkdirSync(tmp, { recursive: true });
  const userDataDir = mkdtempSync(join(tmp, "chromium-"));
  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless,
    ignoreHTTPSErrors: true,
    viewport: { width: 1100, height: 800 },
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, CHROMIUM_FLAG, `--remote-debugging-port=${PORTS.cdp}`],
  });
  let [worker] = context.serviceWorkers();
  if (!worker) worker = await context.waitForEvent("serviceworker", { timeout: 15000 });
  const version = context.browser()?.version() ?? (await worker.evaluate(() => navigator.userAgent));
  return {
    name: "chromium",
    version,
    context,
    worker,
    // Trusted input into the extension popup (not a Playwright page).
    cdp: new Cdp(PORTS.cdp),
    newPage: () => context.newPage(),
    close: async () => {
      await context.close();
      rmSync(userDataDir, { recursive: true, force: true });
    },
  };
}

export async function launchFirefox({ headless = true, prefs = {} } = {}) {
  const ext = join(dist, "firefox");
  // ADR 0008 wrapper, when it exists (built by tools/playwright-firefox-macos/setup.sh).
  const wrapper = join(repo, "target/playwright-firefox-macos/firefox");
  const browser = await firefox.launch({
    headless,
    executablePath: process.platform === "darwin" && existsSync(wrapper) ? wrapper : undefined,
    args: ["-start-debugger-server", String(RDP_PORT)],
    firefoxUserPrefs: {
      "devtools.debugger.remote-enabled": true,
      "devtools.debugger.prompt-connection": false,
      "devtools.chrome.enabled": true,
      "network.dns.localDomains": [firefoxLocalDomains(), ...spikeHosts()].join(","),
      ...prefs,
    },
  });
  const addon = await installTemporaryAddon(RDP_PORT, ext);
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1100, height: 800 } });
  return {
    name: "firefox",
    version: browser.version(),
    addon,
    context,
    newPage: () => context.newPage(),
    close: () => browser.close(),
  };
}
