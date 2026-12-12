// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Runs Mozilla's add-on linter (`web-ext lint`) on the built extension and
// fails on every error and on every warning that is not accepted below.
// Usage: node lint-extension.mjs <path to the built extension>

import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Accepted warnings. `max` is the number of occurrences allowed, so a new
// occurrence of the same kind (for example in our own code) still fails.
const accepted = [
  {
    code: "UNSAFE_VAR_ASSIGNMENT",
    file: /^assets\/(?:popup|preact)-[^/]+\.js$/,
    max: 1,
    reason:
      "Preact's runtime assigns innerHTML to support dangerouslySetInnerHTML; " +
      "PassReach code never uses that prop (ADR 0006).",
  },
];

const here = dirname(fileURLToPath(import.meta.url));
const sourceDir = resolve(process.argv[2] ?? join(here, "../../apps/extension/dist"));
const webExt = join(here, "node_modules", ".bin", "web-ext");

const run = spawnSync(
  webExt,
  ["lint", "--source-dir", sourceDir, "--output", "json", "--no-input"],
  { encoding: "utf8" },
);
if (run.error) {
  console.error(`web-ext lint could not be started: ${run.error.message}`);
  process.exit(1);
}

let report;
try {
  report = JSON.parse(run.stdout);
} catch {
  console.error("web-ext lint did not print a JSON report:");
  console.error(run.stdout, run.stderr);
  process.exit(1);
}

const show = (kind, m) =>
  console.error(`  ${kind} ${m.code} ${m.file ?? ""}${m.line ? `:${m.line}` : ""} ${m.message}`);

let failed = false;
for (const m of report.errors) {
  show("error  ", m);
  failed = true;
}

const used = new Map();
for (const m of report.warnings) {
  const rule = accepted.find((a) => a.code === m.code && a.file.test(m.file ?? ""));
  if (rule) {
    used.set(rule, (used.get(rule) ?? 0) + 1);
    continue;
  }
  show("warning", m);
  failed = true;
}
for (const [rule, n] of used) {
  if (n > rule.max) {
    console.error(`  warning ${rule.code}: ${n} occurrences, at most ${rule.max} accepted`);
    failed = true;
  }
}
for (const m of report.notices) {
  show("notice ", m);
}

const s = report.summary;
console.log(
  `web-ext lint: ${s.errors} errors, ${s.warnings} warnings ` +
    `(${[...used.values()].reduce((a, b) => a + b, 0)} accepted), ${s.notices} notices`,
);
process.exit(failed ? 1 : 0);
