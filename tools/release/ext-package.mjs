// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// E-12: the store packages of the extension, prepared, never uploaded.
// From the builds of `just ext-build-alpha` (apps/extension/dist for
// Firefox, target/extension-chromium for Chromium) it writes into
// dist/release/:
//   passreach-<version>-chromium.zip   Chrome Web Store (and Edge)
//   passreach-<version>-firefox.zip    addons.mozilla.org
//   passreach-<version>-source.zip     source package for Mozilla's review
//                                      (the committed tree at HEAD)
//   RELEASE-NOTES.md                   from CHANGELOG.md
//   SHA256SUMS                         of everything above
// Every archive is byte-for-byte reproducible (tools/release/zip.mjs).
// It refuses a demo build (fake client) and a test build (PR_DEV_HOSTS).
// Usage: node tools/release/ext-package.mjs [--allow-demo]

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import process from "node:process";
import { releaseNotes } from "./notes.mjs";
import { manifestVersion, readVersion, repo } from "./version.mjs";
import { zip, zipDir } from "./zip.mjs";

/** Paths left out of the source package: research spikes are not needed to build. */
const SOURCE_EXCLUDE = [/^spikes\//];

/**
 * Checks a built manifest against the release; returns the problems.
 * @param {Record<string, unknown>} m
 * @param {string} version
 * @param {boolean} allowDemo
 */
export function checkManifest(m, version, allowDemo) {
  /** @type {string[]} */
  const problems = [];
  if (m["version"] !== manifestVersion(version)) problems.push(`version ${String(m["version"])} is not ${manifestVersion(version)} (rebuild the extension)`);
  if (m["host_permissions"] !== undefined) problems.push("host_permissions present: a test build (PR_DEV_HOSTS=1) must not be packaged");
  if (!allowDemo && m["name"] !== "PassReach (alpha)") problems.push(`name "${String(m["name"])}": not the real client; build with \`just ext-build-alpha\``);
  return problems;
}

/** The committed tree at HEAD as path -> bytes (never the working tree). */
function sourceTree() {
  const ls = spawnSync("git", ["ls-tree", "-r", "-z", "--full-tree", "HEAD"], { cwd: repo, maxBuffer: 1 << 28 });
  if (ls.status !== 0) throw new Error(`git ls-tree failed: ${ls.stderr.toString()}`);
  /** @type {{ path: string, oid: string }[]} */
  const blobs = [];
  for (const rec of ls.stdout.toString("utf8").split("\0")) {
    const m = /^(\d+) (\w+) ([0-9a-f]+)\t(.*)$/s.exec(rec);
    if (m === null || m[2] !== "blob" || m[1] === "120000") continue;
    const path = /** @type {string} */ (m[4]);
    if (SOURCE_EXCLUDE.some((re) => re.test(path))) continue;
    blobs.push({ path, oid: /** @type {string} */ (m[3]) });
  }
  const cat = spawnSync("git", ["cat-file", "--batch"], {
    cwd: repo,
    input: blobs.map((b) => `${b.oid}\n`).join(""),
    maxBuffer: 1 << 30,
  });
  if (cat.status !== 0) throw new Error(`git cat-file failed: ${cat.stderr.toString()}`);
  /** @type {Map<string, Uint8Array>} */
  const out = new Map();
  let pos = 0;
  const buf = cat.stdout;
  for (const b of blobs) {
    const nl = buf.indexOf(10, pos);
    const size = Number(buf.subarray(pos, nl).toString("ascii").split(" ")[2]);
    out.set(b.path, buf.subarray(nl + 1, nl + 1 + size));
    pos = nl + 1 + size + 1;
  }
  return out;
}

const sha256 = (/** @type {Uint8Array} */ data) => createHash("sha256").update(data).digest("hex");

if (process.argv[1] !== undefined && basename(process.argv[1]) === "ext-package.mjs") {
  const allowDemo = process.argv.includes("--allow-demo");
  const version = readVersion();
  const builds = { chromium: join(repo, "target", "extension-chromium"), firefox: join(repo, "apps", "extension", "dist") };
  let failed = false;
  for (const [browser, dir] of Object.entries(builds)) {
    const file = join(dir, "manifest.json");
    if (!existsSync(file)) {
      process.stderr.write(`ext-package: ${file} is missing; run \`just ext-build-alpha\` first.\n`);
      process.exit(1);
    }
    for (const p of checkManifest(JSON.parse(readFileSync(file, "utf8")), version, allowDemo)) {
      process.stderr.write(`ext-package: ${browser}: ${p}\n`);
      failed = true;
    }
  }
  if (failed) process.exit(1);
  const out = join(repo, "dist", "release");
  mkdirSync(out, { recursive: true });
  /** @type {[string, Uint8Array][]} */
  const files = [
    [`passreach-${version}-chromium.zip`, zipDir(builds.chromium)],
    [`passreach-${version}-firefox.zip`, zipDir(builds.firefox)],
    [`passreach-${version}-source.zip`, zip(sourceTree())],
    ["RELEASE-NOTES.md", Buffer.from(releaseNotes(version), "utf8")],
  ];
  for (const [name, data] of files) writeFileSync(join(out, name), data);
  const sums = files.map(([name, data]) => `${sha256(data)}  ${name}\n`).join("");
  writeFileSync(join(out, "SHA256SUMS"), sums);
  process.stdout.write(`ext-package: ${version} (manifest ${manifestVersion(version)}) in dist/release/\n${sums}`);
}
