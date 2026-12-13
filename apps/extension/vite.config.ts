// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { defineConfig } from "vite";

// JSX settings (automatic runtime, Preact) come from tsconfig.json, so no
// framework plugin and none of its transitive dependencies are needed.
export default defineConfig({
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
    modulePreload: { polyfill: false },
    rolldownOptions: {
      input: { popup: "popup.html", patterns: "patterns.html" },
      // Preact is shared by the popup and the pattern book; a fixed chunk
      // name keeps the add-on linter's accepted innerHTML warning (ADR 0006)
      // pinned to Preact's runtime.
      output: {
        codeSplitting: { groups: [{ name: "preact", test: /node_modules[\\/]preact[\\/]/ }] },
      },
    },
  },
  preview: {
    host: "127.0.0.1",
    // Same variable as playwright.config.ts (several checkouts at once).
    port: Number(process.env["PR_EXT_PORT"] ?? "4173"),
    strictPort: true,
  },
});
