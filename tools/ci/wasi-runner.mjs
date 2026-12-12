// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Cargo runner for wasm32-wasip1 test binaries under Node's WASI (ADR 0526).
// `just vectors` sets CARGO_TARGET_WASM32_WASIP1_RUNNER to this script, so
// `cargo test --target wasm32-wasip1` runs the vector tests as WebAssembly.
// Only the repository root is visible to the module (read access to
// spec/vectors and crate vector files); the exit code is passed through.
// Usage: node tools/ci/wasi-runner.mjs <test.wasm> [libtest args...]

import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { WASI } from "node:wasi";

const [wasmPath, ...args] = process.argv.slice(2);
if (!wasmPath) {
  console.error("usage: wasi-runner.mjs <module.wasm> [args...]");
  process.exit(2);
}
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const wasi = new WASI({
  version: "preview1",
  args: [wasmPath, ...args],
  env: { RUST_BACKTRACE: "0" },
  preopens: { [root]: root },
  returnOnExit: true,
});
const module = await WebAssembly.compile(await readFile(wasmPath));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exitCode = wasi.start(instance);
