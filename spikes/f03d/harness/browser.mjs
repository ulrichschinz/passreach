// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// WASM in browsers, through the Playwright of apps/extension
// (`npm ci --ignore-scripts` there, `npx playwright install chromium firefox`,
// on macOS `tools/playwright-firefox-macos/setup.sh apps/extension`).
//
//   node harness/browser.mjs <target> <base|simd> [runs=7] [impls=rustcrypto_wipe]
//
// target:
//   chromium  dedicated module worker in headless Chromium (full browser, new headless)
//   firefox   dedicated module worker in headless Firefox (macOS wrapper, ADR 0008)
//   mv3       service worker of an unpacked MV3 extension in headless Chromium
//
// Prints one JSON object; progress goes to stderr. Starts a static HTTP
// server on 127.0.0.1 (worker targets) and stops it and the browser at the end.
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { readFileSync, existsSync, mkdtempSync, cpSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir, loadavg } from 'node:os';
import { join, resolve, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const spike = resolve(here, '..');
const repo = resolve(spike, '../..');
const require = createRequire(join(repo, 'apps/extension/package.json'));
const { chromium, firefox } = require('@playwright/test');

const [target, variant, runs = '7', impls = 'rustcrypto_wipe'] = process.argv.slice(2);
if (!['chromium', 'firefox', 'mv3'].includes(target) || !['base', 'simd'].includes(variant)) {
  throw new Error('usage: browser.mjs <chromium|firefox|mv3> <base|simd> [runs] [impls]');
}
const wasmFile = join(spike, 'target/wasm', `${variant}.wasm`);
if (!existsSync(wasmFile)) throw new Error(`${wasmFile} missing; run harness/build-wasm.sh`);
const params = { wasm: `${variant}.wasm`, runs: Number(runs), impls: impls.split(',') };
const log = (m) => process.stderr.write(m + '\n');
const load_before = loadavg();

function serve() {
  const types = { '.mjs': 'text/javascript', '.html': 'text/html', '.json': 'application/json', '.wasm': 'application/wasm' };
  const files = {
    '/page.html': join(here, 'page.html'),
    '/worker.mjs': join(here, 'worker.mjs'),
    '/bench-core.mjs': join(here, 'bench-core.mjs'),
    '/expected-tags.json': join(spike, 'expected-tags.json'),
    '/base.wasm': join(spike, 'target/wasm/base.wasm'),
    '/simd.wasm': join(spike, 'target/wasm/simd.wasm'),
  };
  const srv = createServer((req, res) => {
    const f = files[new URL(req.url, 'http://x').pathname];
    if (!f || !existsSync(f)) { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'content-type': types[extname(f)], 'cache-control': 'no-store' }).end(readFileSync(f));
  });
  return new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv)));
}

let result;
if (target === 'mv3') {
  const ext = mkdtempSync(join(tmpdir(), 'f03d-mv3-'));
  const profile = mkdtempSync(join(tmpdir(), 'f03d-profile-'));
  cpSync(join(here, 'mv3'), ext, { recursive: true });
  copyFileSync(join(here, 'bench-core.mjs'), join(ext, 'bench-core.mjs'));
  copyFileSync(join(spike, 'expected-tags.json'), join(ext, 'expected-tags.json'));
  copyFileSync(wasmFile, join(ext, `${variant}.wasm`));
  const ctx = await chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    headless: true,
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  });
  try {
    let [sw] = ctx.serviceWorkers();
    if (!sw) sw = await ctx.waitForEvent('serviceworker', { timeout: 30000 });
    log(`service worker: ${sw.url()}`);
    result = await sw.evaluate((p) => self.f03d(p), params);
    result.browser_version = ctx.browser()?.version() ?? null;
  } finally {
    await ctx.close();
    rmSync(ext, { recursive: true, force: true });
    rmSync(profile, { recursive: true, force: true });
  }
} else {
  const srv = await serve();
  const base = `http://127.0.0.1:${srv.address().port}`;
  const opts = { headless: true };
  if (target === 'chromium') opts.channel = 'chromium';
  const mac = join(repo, 'target/playwright-firefox-macos/firefox');
  if (target === 'firefox' && process.platform === 'darwin') {
    if (!existsSync(mac)) throw new Error('run tools/playwright-firefox-macos/setup.sh apps/extension first (ADR 0008)');
    opts.executablePath = mac;
  }
  const browser = await (target === 'firefox' ? firefox : chromium).launch(opts);
  try {
    const page = await browser.newPage();
    page.on('console', (m) => log(`[${target}] ${m.text()}`));
    await page.goto(`${base}/page.html`);
    await page.waitForFunction(() => window.ready === true);
    result = await page.evaluate((p) => window.runInWorker(p), params);
    result.browser_version = browser.version();
  } finally {
    await browser.close();
    await new Promise((ok) => srv.close(ok));
  }
}
console.log(JSON.stringify({ target, variant, load_before, load_after: loadavg(), ...result }));
