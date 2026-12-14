// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Release notes from CHANGELOG.md (E-12): the section `## [<version>]`, or,
// while the version is still being prepared, `## [Unreleased]`.
// Usage: node tools/release/notes.mjs [version]   (prints Markdown)

import { readFileSync } from "node:fs";
import { basename, join } from "node:path";
import process from "node:process";
import { readVersion, repo } from "./version.mjs";

/**
 * @param {string} changelog the text of CHANGELOG.md
 * @param {string} version
 * @returns {{ heading: string, body: string, prepared: boolean }}
 */
export function releaseSection(changelog, version) {
  const lines = changelog.split("\n");
  const find = (/** @type {string} */ label) =>
    lines.findIndex((l) => l.startsWith(`## [${label}]`));
  let start = find(version);
  const prepared = start < 0;
  if (prepared) start = find("Unreleased");
  if (start < 0) throw new Error(`CHANGELOG.md has neither ## [${version}] nor ## [Unreleased]`);
  let end = lines.findIndex((l, i) => i > start && /^## \[/.test(l));
  if (end < 0) end = lines.length;
  // Link reference definitions at the end belong to the whole file.
  const body = lines
    .slice(start + 1, end)
    .filter((l) => !/^\[[^\]]+\]: /.test(l))
    .join("\n")
    .trim();
  return { heading: lines[start] ?? "", body, prepared };
}

/** @param {string} version */
export function releaseNotes(version) {
  const { body, prepared } = releaseSection(readFileSync(join(repo, "CHANGELOG.md"), "utf8"), version);
  const note = prepared
    ? `> Prepared from the Unreleased section of CHANGELOG.md; give it a \`## [${version}] - <date>\` heading before publishing.\n\n`
    : "";
  return `# PassReach ${version}\n\n${note}${body}\n`;
}

if (process.argv[1] !== undefined && basename(process.argv[1]) === "notes.mjs") {
  process.stdout.write(releaseNotes(process.argv[2] ?? readVersion()));
}
