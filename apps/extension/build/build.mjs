// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Builds the extension for both browsers (ADR 0600):
//   1. the pr-wasm bindings with the fake client (`just wasm-fake`, ADR 0576),
//   2. the pages (vite mode "pages") and the background (mode "background")
//      into apps/extension/dist,
//   3. dist/manifest.json for Firefox (dist/ is what `web-ext lint` and
//      `web-ext run` use), and a copy of dist/ with the Chromium manifest
//      in target/extension-chromium/ (git-ignored build output).
// Usage: [PR_CLIENT=real PR_WASM_PKG=<dir>] node build/build.mjs [--no-wasm] [--watch]
//   PR_CLIENT=real  build on the real client package in PR_WASM_PKG (absolute,
//                   or relative to the repo); no fake build, no fake check
//   --no-wasm  reuse target/wasm-pkg-fake as it is (it must exist)
//   --watch    rebuild dist/ (the Firefox build, `just ext-dev`) on change;
//              target/extension-chromium is written once at the start

/// <reference types="node" />

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { manifestVersion, readVersion } from "../../../tools/release/version.mjs";
import { manifest } from "./manifest.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const ext = resolve(here, "..");
const repo = resolve(ext, "../..");
const dist = join(ext, "dist");
const chromium = join(repo, "target", "extension-chromium");
const real = process.env["PR_CLIENT"] === "real";
const pkgEnv = process.env["PR_WASM_PKG"] ?? "";
if (real && pkgEnv === "") {
  process.stderr.write("build: PR_CLIENT=real needs PR_WASM_PKG (the real pr-wasm package directory).\n");
  process.exit(1);
}
const wasmPkg = real ? join(resolve(repo, pkgEnv), "pr_wasm.js") : join(repo, "target", "wasm-pkg-fake", "pr_wasm.js");

if (!real && !process.argv.includes("--no-wasm")) {
  const run = spawnSync("just", ["wasm-fake"], { cwd: repo, stdio: "inherit" });
  if (run.error !== undefined || run.status !== 0) {
    process.stderr.write("build: `just wasm-fake` failed; the background needs the pr-wasm bindings.\n");
    process.exit(1);
  }
}
if (!existsSync(wasmPkg)) {
  process.stderr.write(`build: ${wasmPkg} is missing; run \`just wasm-fake\` first.\n`);
  process.exit(1);
}

const configFile = join(ext, "vite.config.ts");
const watch = process.argv.includes("--watch") ? { build: { watch: {}, emptyOutDir: false } } : {};
await build({ root: ext, configFile, mode: "pages", logLevel: "warn", ...watch });
await build({ root: ext, configFile, mode: "background", logLevel: "warn", ...watch });
await build({ root: ext, configFile, mode: "content", logLevel: "warn", ...watch });
await build({ root: ext, configFile, mode: "capture", logLevel: "warn", ...watch });
await build({ root: ext, configFile, mode: "passkey-page", logLevel: "warn", ...watch });
await build({ root: ext, configFile, mode: "passkey-bridge", logLevel: "warn", ...watch });

// E-12: the release version is the Cargo workspace version; package.json
// must carry the same string so npm and the stores never disagree.
const release = readVersion();
const pkg = /** @type {unknown} */ (JSON.parse(readFileSync(join(ext, "package.json"), "utf8")));
const pkgVersion = typeof pkg === "object" && pkg !== null && "version" in pkg && typeof pkg.version === "string" ? pkg.version : "";
if (pkgVersion !== release) {
  process.stderr.write(`build: apps/extension/package.json has version ${pkgVersion}, Cargo.toml ${release}; make them equal.\n`);
  process.exit(1);
}
const version = { manifest: manifestVersion(release), name: release };
const json = (/** @type {unknown} */ value) => `${JSON.stringify(value, null, 2)}\n`;
// The toolbar and package icons (build/icons.mjs, committed PNGs).
cpSync(join(ext, "icons"), join(dist, "icons"), { recursive: true });
writeFileSync(join(dist, "manifest.json"), json(manifest("firefox", version)));

rmSync(chromium, { recursive: true, force: true });
cpSync(dist, chromium, { recursive: true });
writeFileSync(join(chromium, "manifest.json"), json(manifest("chromium", version)));

process.stdout.write(`build: Firefox in ${dist}, Chromium in ${chromium}\n`);
