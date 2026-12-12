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
    },
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
    strictPort: true,
  },
});
