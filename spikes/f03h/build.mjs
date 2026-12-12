// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Builds the F-03h test extension into dist/chromium and dist/firefox.
// No bundler: the sources in extension/ are copied as they are and each
// browser gets its own manifest.json.

import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, "extension");

const common = {
  manifest_version: 3,
  name: "PassReach F-03h field-mark spike (test only)",
  version: "0.0.1",
  description: "Measures whether a field mark can open the action popup. Not for real use.",
  action: { default_title: "PassReach F-03h", default_popup: "popup.html" },
  permissions: ["storage", "contextMenus"],
  // Only the local measurement control server. Content-script matches are
  // limited to the T-03 test hosts.
  host_permissions: ["http://127.0.0.1:47990/*"],
  commands: {
    _execute_action: {
      suggested_key: { default: "Ctrl+Shift+L", mac: "Command+Shift+L" },
    },
    "open-popup": {
      suggested_key: { default: "Alt+Shift+P", mac: "Alt+Shift+P" },
      description: "Open the popup through commands.onCommand + action.openPopup()",
    },
  },
};

const contentScript = {
  matches: ["https://*.test/*", "http://*.test/*"],
  js: ["content.js"],
  all_frames: true,
  match_about_blank: true,
  match_origin_as_fallback: true,
  run_at: "document_idle",
};

const manifests = {
  chromium: {
    ...common,
    minimum_chrome_version: "127",
    background: { service_worker: "background.js" },
    content_scripts: [contentScript],
  },
  firefox: {
    ...common,
    background: { scripts: ["background.js"] },
    content_scripts: [contentScript],
    browser_specific_settings: {
      gecko: {
        id: "f03h-spike@passreach",
        strict_min_version: "128.0",
        data_collection_permissions: { required: ["none"] },
      },
    },
  },
};

for (const [browser, manifest] of Object.entries(manifests)) {
  const out = join(here, "dist", browser);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  for (const f of ["background.js", "content.js", "popup.html", "popup.js"]) cpSync(join(src, f), join(out, f));
  writeFileSync(join(out, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`built ${out}`);
}
