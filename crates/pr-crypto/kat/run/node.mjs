// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Runs pr-crypto's known-answer vectors inside WebAssembly under Node.
//
// Usage: node node.mjs <wasm-bindgen --target web output dir> <report.json>
//
// Loads the module built from crates/pr-crypto/kat, calls run_vectors("")
// and writes the JSON report. `just crypto-vectors` compares it byte for
// byte with the native and browser reports. Exits non-zero on any failed
// case.

import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [pkgDir, out] = process.argv.slice(2);
if (!pkgDir || !out) {
    console.error("usage: node node.mjs <pkg dir> <report.json>");
    process.exit(2);
}

const glue = await import(pathToFileURL(resolve(pkgDir, "pr_crypto_kat.js")).href);
glue.initSync({ module: readFileSync(join(pkgDir, "pr_crypto_kat_bg.wasm")) });

const started = performance.now();
const report = glue.run_vectors("");
const seconds = ((performance.now() - started) / 1000).toFixed(1);
writeFileSync(out, report);

const total = JSON.parse(report).total;
console.log(`node ${process.version}: ${total.passed} passed, ${total.failed} failed (${seconds} s)`);
process.exit(total.failed === 0 ? 0 : 1);
