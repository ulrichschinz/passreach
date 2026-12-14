// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The one release version of PassReach (E-12): `[workspace.package] version`
// in the root Cargo.toml. The extension, the release notes and the release
// archives all take it from here, so they cannot drift.
//
// Browsers accept only 1 to 4 dot-separated integers as the manifest
// `version`, and both stores refuse an update whose version is not higher.
// A SemVer pre-release therefore maps to a fourth component that sorts
// below the final release:
//   X.Y.Z-alpha.N -> X.Y.Z.N        (N < 100)
//   X.Y.Z-beta.N  -> X.Y.Z.(100+N)
//   X.Y.Z-rc.N    -> X.Y.Z.(500+N)
//   X.Y.Z         -> X.Y.Z.1000
// Chromium shows the SemVer string through `version_name`.

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const repo = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

/** @param {string} cargoToml the text of the root Cargo.toml */
export function workspaceVersion(cargoToml) {
  const section = /^\[workspace\.package\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(cargoToml);
  const line = section === null ? null : /^version\s*=\s*"([^"]+)"\s*$/m.exec(section[1] ?? "");
  if (line === null || line[1] === undefined) {
    throw new Error("Cargo.toml has no [workspace.package] version");
  }
  return line[1];
}

/** The version of this checkout. */
export function readVersion() {
  return workspaceVersion(readFileSync(join(repo, "Cargo.toml"), "utf8"));
}

const PRE = /** @type {const} */ ({ alpha: [0, 99], beta: [100, 199], rc: [500, 599] });

/**
 * The browser manifest version of a SemVer release version.
 * @param {string} semver
 */
export function manifestVersion(semver) {
  const m = /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})(?:-(alpha|beta|rc)\.(0|[1-9]\d{0,2}))?$/.exec(semver);
  if (m === null) {
    throw new Error(`release version ${semver} is not X.Y.Z or X.Y.Z-(alpha|beta|rc).N`);
  }
  const [, major, minor, patch, kind, n] = m;
  if (kind === undefined || n === undefined) {
    return `${major}.${minor}.${patch}.1000`;
  }
  const [base, max] = PRE[/** @type {keyof typeof PRE} */ (kind)];
  const fourth = base + Number(n);
  if (fourth > max) {
    throw new Error(`pre-release number of ${semver} is too large for the manifest mapping`);
  }
  return `${major}.${minor}.${patch}.${fourth}`;
}
