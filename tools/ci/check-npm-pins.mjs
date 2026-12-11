// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Fails unless every dependency in the given package.json files is pinned to
// an exact version (no ^, ~, ranges, tags, URLs or git references).
// Usage: node tools/ci/check-npm-pins.mjs <package.json>...

import { readFileSync } from "node:fs";

const sections = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
  "overrides",
];
const exact = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error("usage: check-npm-pins.mjs <package.json>...");
  process.exit(2);
}

let bad = 0;
let total = 0;
for (const file of files) {
  const pkg = JSON.parse(readFileSync(file, "utf8"));
  for (const section of sections) {
    for (const [name, spec] of Object.entries(pkg[section] ?? {})) {
      total += 1;
      if (typeof spec !== "string" || !exact.test(spec)) {
        console.error(`${file}: ${section}.${name} = ${JSON.stringify(spec)} is not an exact version`);
        bad += 1;
      }
    }
  }
}
if (bad > 0) {
  process.exit(1);
}
console.log(`npm-pins: ${total} dependencies in ${files.length} files are pinned exactly.`);
