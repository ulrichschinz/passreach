// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Tests of the release tools (E-12). Run: just release-test

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { gunzipSync, inflateRawSync } from "node:zlib";
import { checkManifest } from "./ext-package.mjs";
import { releaseSection } from "./notes.mjs";
import { tarGz } from "./tar.mjs";
import { manifestVersion, readVersion, repo, workspaceVersion } from "./version.mjs";
import { zip } from "./zip.mjs";

test("the workspace version is read from [workspace.package]", () => {
  const toml = '[workspace]\nmembers = []\n\n[workspace.package]\nedition = "2024"\nversion = "1.2.3-beta.4"\n\n[workspace.dependencies]\nversion = "9.9.9"\n';
  assert.equal(workspaceVersion(toml), "1.2.3-beta.4");
  assert.throws(() => workspaceVersion('[package]\nversion = "1.0.0"\n'));
});

test("the version is consistent across Cargo, the extension and the docs", () => {
  const v = readVersion();
  assert.equal(v, "0.2.0-alpha.1");
  const pkg = JSON.parse(readFileSync(join(repo, "apps/extension/package.json"), "utf8"));
  assert.equal(pkg.version, v);
  const lock = JSON.parse(readFileSync(join(repo, "apps/extension/package-lock.json"), "utf8"));
  assert.equal(lock.version, v);
  assert.equal(lock.packages[""].version, v);
});

test("pre-releases map to manifest versions below the final release", () => {
  assert.equal(manifestVersion("0.2.0-alpha.1"), "0.2.0.1");
  assert.equal(manifestVersion("0.2.0-beta.2"), "0.2.0.102");
  assert.equal(manifestVersion("0.2.0-rc.1"), "0.2.0.501");
  assert.equal(manifestVersion("0.2.0"), "0.2.0.1000");
  const order = ["0.1.9", "0.2.0-alpha.1", "0.2.0-alpha.2", "0.2.0-beta.1", "0.2.0-rc.1", "0.2.0", "0.2.1-alpha.1"].map(manifestVersion);
  const cmp = (/** @type {string} */ a, /** @type {string} */ b) => {
    const x = a.split(".").map(Number);
    const y = b.split(".").map(Number);
    for (let i = 0; i < 4; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
    return 0;
  };
  for (let i = 1; i < order.length; i++) assert.ok(cmp(/** @type {string} */ (order[i - 1]), /** @type {string} */ (order[i])) < 0, `${order[i - 1]} < ${order[i]}`);
  for (const bad of ["1.0", "1.0.0-dev.1", "01.0.0", "1.0.0-alpha.100", "1.0.0-alpha"]) assert.throws(() => manifestVersion(bad), bad);
});

/** Reads the entries of an archive written by zip(). */
function unzip(/** @type {Buffer} */ buf) {
  const end = buf.length - 22;
  assert.equal(buf.readUInt32LE(end), 0x06054b50);
  const count = buf.readUInt16LE(end + 10);
  let p = buf.readUInt32LE(end + 16);
  /** @type {Map<string, Buffer>} */
  const out = new Map();
  for (let i = 0; i < count; i++) {
    assert.equal(buf.readUInt32LE(p), 0x02014b50);
    const method = buf.readUInt16LE(p + 10);
    const csize = buf.readUInt32LE(p + 20);
    const nlen = buf.readUInt16LE(p + 28);
    const off = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nlen).toString("utf8");
    const lnlen = buf.readUInt16LE(off + 26);
    const data = buf.subarray(off + 30 + lnlen, off + 30 + lnlen + csize);
    out.set(name, method === 8 ? inflateRawSync(data) : Buffer.from(data));
    p += 46 + nlen;
  }
  return out;
}

test("zip is reproducible, sorted and round-trips", () => {
  const a = new Map([["b/two.txt", Buffer.from("two ".repeat(100))], ["a.json", Buffer.from("{}")]]);
  const b = new Map([["a.json", Buffer.from("{}")], ["b/two.txt", Buffer.from("two ".repeat(100))]]);
  const za = zip(a);
  assert.deepEqual(za, zip(b));
  const back = unzip(za);
  assert.deepEqual([...back.keys()], ["a.json", "b/two.txt"]);
  assert.equal(back.get("b/two.txt")?.toString(), "two ".repeat(100));
  assert.throws(() => zip(new Map([["../x", Buffer.from("x")]])));
});

test("tar.gz is reproducible and marks programs executable", () => {
  const files = [{ name: "passreach", data: Buffer.from("bin"), exec: true }, { name: "README.md", data: Buffer.from("hi"), exec: false }];
  const t = tarGz("passreach-1.0.0-x", files);
  assert.deepEqual(t, tarGz("passreach-1.0.0-x", files));
  const raw = gunzipSync(t);
  assert.equal(raw.subarray(512, 512 + 27).toString(), "passreach-1.0.0-x/passreach");
  assert.equal(raw.subarray(512 + 100, 512 + 107).toString(), "0000755");
  assert.equal(raw.subarray(512 + 136, 512 + 147).toString(), "00000000000");
});

test("release notes come from the version's CHANGELOG section, else Unreleased", () => {
  const log = "# Changelog\n\n## [Unreleased]\n\n- next\n\n## [0.1.0] - 2026-01-01\n\n- first\n\n[0.1.0]: https://example.org\n";
  assert.deepEqual(releaseSection(log, "0.1.0"), { heading: "## [0.1.0] - 2026-01-01", body: "- first", prepared: false });
  assert.deepEqual(releaseSection(log, "0.2.0"), { heading: "## [Unreleased]", body: "- next", prepared: true });
});

test("the packager refuses demo, test and stale builds", () => {
  const ok = { name: "PassReach (alpha)", version: "0.2.0.1" };
  assert.deepEqual(checkManifest(ok, "0.2.0-alpha.1", false), []);
  assert.equal(checkManifest({ ...ok, name: "PassReach (pre-alpha, demo data)" }, "0.2.0-alpha.1", false).length, 1);
  assert.deepEqual(checkManifest({ ...ok, name: "PassReach (pre-alpha, demo data)" }, "0.2.0-alpha.1", true), []);
  assert.equal(checkManifest({ ...ok, host_permissions: ["http://127.0.0.1/*"] }, "0.2.0-alpha.1", false).length, 1);
  assert.equal(checkManifest({ ...ok, version: "0.0.0" }, "0.2.0-alpha.1", false).length, 1);
});
