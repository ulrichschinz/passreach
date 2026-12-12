// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Runs pr-crypto's known-answer vectors inside WebAssembly in a browser.
//
// Usage: node browser.mjs <pkg dir> <out dir> <chromium|firefox> [...]
//
// Serves the wasm-bindgen (--target web) output on 127.0.0.1, opens a page
// in headless Playwright browsers that imports the module and calls
// run_vectors(""), and writes <out dir>/<browser>.json. Playwright comes
// from apps/extension (pinned in its lockfile); on macOS Firefox starts
// through the wrapper of ADR 0008 when `just ext-browsers` has built it.
// Exits non-zero on any failed case.

import { createServer } from "node:http";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const require = createRequire(join(repo, "apps/extension/package.json"));
const playwright = require("@playwright/test");

const [pkgDir, outDir, ...browsers] = process.argv.slice(2);
if (!pkgDir || !outDir || browsers.length === 0) {
    console.error("usage: node browser.mjs <pkg dir> <out dir> <chromium|firefox> [...]");
    process.exit(2);
}

const page = `<!doctype html><meta charset="utf-8"><title>pr-crypto vectors</title>
<script type="module">
import init, { run_vectors } from "./pr_crypto_kat.js";
try {
  await init();
  const t0 = performance.now();
  window.prReport = run_vectors("");
  window.prSeconds = (performance.now() - t0) / 1000;
} catch (e) {
  window.prError = String(e && e.stack || e);
}
</script>`;

const files = {
    "/": ["text/html", Buffer.from(page)],
    "/pr_crypto_kat.js": ["text/javascript", readFileSync(join(pkgDir, "pr_crypto_kat.js"))],
    "/pr_crypto_kat_bg.wasm": ["application/wasm", readFileSync(join(pkgDir, "pr_crypto_kat_bg.wasm"))],
};
const server = createServer((req, res) => {
    const f = files[req.url];
    if (!f) {
        res.writeHead(404).end();
        return;
    }
    res.writeHead(200, { "content-type": f[0] }).end(f[1]);
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const url = `http://127.0.0.1:${server.address().port}/`;

const firefoxWrapper = join(repo, "target/playwright-firefox-macos/firefox");
let failed = 0;
try {
    for (const name of browsers) {
        const type = playwright[name];
        if (!type) throw new Error(`unknown browser ${name}`);
        const options = { headless: true };
        if (name === "firefox" && process.platform === "darwin" && existsSync(firefoxWrapper)) {
            options.executablePath = firefoxWrapper;
        }
        const browser = await type.launch(options);
        try {
            const tab = await browser.newPage();
            await tab.goto(url);
            await tab.waitForFunction(() => window.prReport || window.prError, null, {
                timeout: 600_000,
                polling: 500,
            });
            const error = await tab.evaluate(() => window.prError);
            if (error) throw new Error(`${name}: ${error}`);
            const report = await tab.evaluate(() => window.prReport);
            const seconds = await tab.evaluate(() => window.prSeconds);
            writeFileSync(join(outDir, `${name}.json`), report);
            const total = JSON.parse(report).total;
            failed += total.failed;
            console.log(
                `${name} ${browser.version()}: ${total.passed} passed, ${total.failed} failed (${seconds.toFixed(1)} s)`,
            );
        } finally {
            await browser.close();
        }
    }
} finally {
    server.close();
}
process.exit(failed === 0 ? 0 : 1);
