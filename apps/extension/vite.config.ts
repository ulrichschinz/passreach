// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { isAbsolute, resolve } from "node:path";
import process from "node:process";
import { defineConfig } from "vite";

// Client switch (E-01 sprint): PR_CLIENT=real builds the background against
// the pr-wasm package in PR_WASM_PKG (a directory with pr_wasm.js, made by
// wasm-bindgen from pr-wasm with the feature `real`). The default is the
// fake client in target/wasm-pkg-fake. Types always come from the fake
// package (src/wasm.ts), which has every method the real one has.
const repo = resolve(import.meta.dirname, "../..");
const client = process.env["PR_CLIENT"] === "real" ? "real" : "fake";
const pkgEnv = process.env["PR_WASM_PKG"];
const wasmPkg = client === "real" && pkgEnv !== undefined && pkgEnv !== "" ? (isAbsolute(pkgEnv) ? pkgEnv : resolve(repo, pkgEnv)) : resolve(repo, "target/wasm-pkg-fake");

// Two builds into one dist/ (ADR 0600), run by build/build.mjs:
//   mode "pages":      the HTML entry points (popup, vault, setup and the
//                      pattern book), one bundle each; Preact is the one
//                      chunk they share, named "preact" so the add-on
//                      linter's accepted innerHTML warning (ADR 0006) stays
//                      pinned to Preact's runtime.
//   mode "background": background.js, one self-contained module (the
//                      Chromium service worker / Firefox event page) plus
//                      the WASM file it fetches from the package.
// JSX settings (automatic runtime, Preact) come from tsconfig.json, so no
// framework plugin and none of its transitive dependencies are needed.
export default defineConfig(({ mode }) => {
  const background = mode === "background";
  if (mode === "capture") {
    // The capture content script (E-06): like fill.js, one classic script.
    return {
      publicDir: false,
      build: {
        outDir: "dist",
        emptyOutDir: false,
        target: "es2022",
        sourcemap: false,
        lib: { entry: "src/fill/capture.ts", formats: ["iife"], name: "passreachCapture", fileName: () => "capture.js" },
      },
    };
  }
  if (mode === "passkey-page" || mode === "passkey-bridge") {
    // The passkey bridge (E-09): the page script (MAIN world) and the
    // isolated bridge, each one classic script without imports.
    const page = mode === "passkey-page";
    return {
      publicDir: false,
      build: {
        outDir: "dist",
        emptyOutDir: false,
        target: "es2022",
        sourcemap: false,
        lib: {
          entry: page ? "src/passkeys/page.ts" : "src/passkeys/bridge.ts",
          formats: ["iife"],
          name: page ? "passreachPasskeyPage" : "passreachPasskeyBridge",
          fileName: () => (page ? "passkey-page.js" : "passkey-bridge.js"),
        },
      },
    };
  }
  if (mode === "content") {
    // The fill content script (E-05): one classic script, no imports at
    // run time (content scripts cannot be modules when injected by file).
    return {
      publicDir: false,
      build: {
        outDir: "dist",
        emptyOutDir: false,
        target: "es2022",
        sourcemap: false,
        lib: { entry: "src/fill/content.ts", formats: ["iife"], name: "passreachFill", fileName: () => "fill.js" },
      },
    };
  }
  return {
    // The pages need no public/ copy step; the manifest is written by build.mjs.
    publicDir: false,
    define: { __PR_CLIENT__: JSON.stringify(client) },
    resolve: { alias: [{ find: /^(?:\.\.\/)+target\/wasm-pkg-fake\//, replacement: `${wasmPkg}/` }] },
    build: {
      outDir: "dist",
      emptyOutDir: !background,
      target: "es2022",
      sourcemap: false,
      modulePreload: { polyfill: false },
      // The WASM module (1.3 MB) and the fonts stay files of their own.
      assetsInlineLimit: 0,
      rolldownOptions: background
        ? {
            input: { background: "src/background/main.ts" },
            output: { entryFileNames: "background.js", assetFileNames: "assets/[name]-[hash][extname]" },
          }
        : {
            input: {
              popup: "popup.html",
              vault: "vault.html",
              setup: "setup.html",
              passkey: "passkey.html",
              patterns: "patterns.html",
              offscreen: "offscreen.html",
            },
            output: {
              // A fixed layout instead of one chunk per sharing pattern: each
              // page loads its entry, Preact and the shared UI, all three
              // announced by modulepreload in its HTML (no waterfall).
              codeSplitting: {
                groups: [
                  { name: "preact", test: /node_modules[\\/]preact[\\/]/, priority: 2 },
                  { name: "shared", test: /node_modules[\\/]@fluent[\\/]|[\\/]src[\\/](?:ui|i18n|app|shared)[\\/]|[\\/]design[\\/]dist[\\/]/, priority: 1 },
                ],
              },
            },
          },
    },
    preview: {
      host: "127.0.0.1",
      // Same variable as playwright.config.ts (several checkouts at once).
      port: Number(process.env["PR_EXT_PORT"] ?? "4173"),
      strictPort: true,
    },
  };
});
