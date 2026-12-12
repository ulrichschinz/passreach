// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Loads the example page in headless Chromium and checks that it lists the
// fake vault with sigils and without errors (F-04 acceptance).
// Usage: node crates/pr-wasm/example/page-check.mjs <dir with Playwright>
// Serves the repository root on a free local port; needs `just wasm-fake`.

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { extname, resolve, sep } from "node:path";
import assert from "node:assert/strict";

const root = resolve(".");
const require = createRequire(resolve(process.argv[2] ?? "apps/extension") + "/");
const { chromium } = require("playwright");

const types = {
  ".html": "text/html",
  ".mjs": "text/javascript",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
};
const server = createServer(async (req, res) => {
  const pathname = decodeURIComponent(new URL(req.url, "http://x").pathname);
  const path = resolve(root, "." + pathname);
  if (!path.startsWith(root + sep)) {
    res.writeHead(403).end();
    return;
  }
  try {
    const file = pathname.endsWith("/") ? resolve(path, "index.html") : path;
    const body = await readFile(file);
    res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream" }).end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const url = `http://127.0.0.1:${server.address().port}/crates/pr-wasm/example/`;

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(url);
  try {
    await page.waitForSelector("body[data-ready]", { state: "attached", timeout: 15000 });
  } catch (e) {
    throw new Error(`the page did not get ready: ${errors.join("; ") || e.message}`);
  }
  const n = await page.locator("#items li").count();
  const sigils = await page.evaluate(
    () => [...document.querySelectorAll("#items img")].filter((i) => i.naturalWidth > 0).length,
  );
  assert.deepEqual(errors, []);
  assert.ok(n > 150, `listed ${n} items`);
  assert.equal(sigils, n, "every row has a sigil");
  console.log(`pr-wasm example page: ok (${n} items in Chromium)`);
} finally {
  await browser.close();
  server.close();
}
