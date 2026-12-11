// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// `npm audit` for tools/web-ext with a reviewed allow-list (ADR 0007).
// Fails on any high or critical finding, and on any finding of lower
// severity whose advisory is not accepted below. Accepted advisories that no
// longer appear are reported so the list can shrink.
// Usage (from tools/web-ext): node check-audit.mjs

import { spawnSync } from "node:child_process";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

// Reviewed 2026-12-11. All reach web-ext 10.10.0 through addons-linter
// (cheerio -> css-select/css-what) and multimatch (minimatch); upstream has
// no release with fixed versions. See ADR 0007 for the risk assessment.
const accepted = new Map([
  ["GHSA-2xp8-p559-r942", "css-what: deep selector nesting overflows the stack"],
  ["GHSA-4x64-245j-54h4", "css-what: re-emits raw structural delimiters"],
  ["GHSA-9j36-46c5-8qff", "css-what: serialising deep ASTs overflows the stack"],
  ["GHSA-c859-jr93-m5j4", "minimatch: escape() mismatch"],
  ["GHSA-g3hv-75wg-m249", "minimatch: globparts amplification DoS"],
]);
const blocking = new Set(["high", "critical"]);

const here = dirname(fileURLToPath(import.meta.url));
const run = spawnSync("npm", ["audit", "--json"], { cwd: here, encoding: "utf8" });
let report;
try {
  report = JSON.parse(run.stdout);
} catch {
  console.error("npm audit did not print a JSON report:", run.stdout, run.stderr);
  process.exit(1);
}
if (report.error) {
  console.error("npm audit failed:", JSON.stringify(report.error));
  process.exit(1);
}

let failed = false;
const seen = new Set();
for (const vuln of Object.values(report.vulnerabilities ?? {})) {
  for (const via of vuln.via) {
    if (typeof via !== "object") continue; // transitive pointer, reported at its source
    const id = String(via.url ?? "").split("/").pop() ?? "";
    seen.add(id);
    if (blocking.has(via.severity)) {
      console.error(`  ${via.severity} ${id} ${via.name}: ${via.title} (never accepted)`);
      failed = true;
    } else if (!accepted.has(id)) {
      console.error(`  ${via.severity} ${id} ${via.name}: ${via.title} (not in the allow-list)`);
      failed = true;
    }
  }
}
for (const id of accepted.keys()) {
  if (!seen.has(id)) {
    console.log(`  note: ${id} no longer reported; remove it from check-audit.mjs and ADR 0007`);
  }
}
const m = report.metadata.vulnerabilities;
console.log(
  `web-ext audit: ${m.total} findings (critical ${m.critical}, high ${m.high}, ` +
    `moderate ${m.moderate}, low ${m.low}); ${seen.size} advisories, ` +
    `${[...seen].filter((id) => accepted.has(id)).length} accepted`,
);
process.exit(failed ? 1 : 0);
