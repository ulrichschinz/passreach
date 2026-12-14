// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Tests of the installer convenience (E-12): tools/release/install.sh and the
// Homebrew formula draft. Run: just release-test

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { collect, formula } from "./homebrew.mjs";
import { tarGz } from "./tar.mjs";
import { repo } from "./version.mjs";

const script = join(repo, "tools/release/install.sh");
const sha = (/** @type {Uint8Array} */ b) => createHash("sha256").update(b).digest("hex");

const PROGRAMS = ["passreachd", "passreach", "passreach-admin"];
const OTHERS = ["passreach.1", "passreach.bash", "_passreach", "passreach.fish"];

/** A fake release archive with its .sha256 file in a fresh directory. */
function fakeArchive(/** @type {{ extra?: string, badSum?: boolean, noSum?: boolean }} */ opt = {}) {
  const dir = mkdtempSync(join(tmpdir(), "pr-install-test-"));
  const top = "passreach-9.9.9-test";
  const files = [
    ...PROGRAMS.map((n) => ({ name: n, data: Buffer.from(`#!/bin/sh\necho ${n} 9.9.9\n`), exec: true })),
    ...OTHERS.map((n) => ({ name: n, data: Buffer.from(n), exec: false })),
  ];
  let data = tarGz(top, files);
  if (opt.extra !== undefined) {
    // An archive with a foreign top directory (built from a second tarGz).
    data = tarGz(opt.extra, files);
  }
  const file = join(dir, `${top}.tar.gz`);
  writeFileSync(file, data);
  if (opt.noSum !== true) {
    writeFileSync(`${file}.sha256`, `${opt.badSum === true ? "0".repeat(64) : sha(data)}  ${top}.tar.gz\n`);
  }
  return { dir, file };
}

function install(/** @type {string} */ dir, /** @type {string[]} */ args) {
  const home = join(dir, "home");
  mkdirSync(home, { recursive: true });
  return spawnSync("sh", [script, ...args], { encoding: "utf8", env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: home, TMPDIR: dir } });
}

test("install.sh installs a verified archive and uninstalls exactly its files", () => {
  const { dir, file } = fakeArchive();
  const prefix = join(dir, "prefix");
  try {
    const r = install(dir, ["--archive", file, "--prefix", prefix]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /checksum ok/);
    for (const p of PROGRAMS) {
      assert.equal(statSync(join(prefix, "bin", p)).mode & 0o777, 0o755);
    }
    assert.ok(existsSync(join(prefix, "share/man/man1/passreach.1")));
    assert.ok(existsSync(join(prefix, "share/bash-completion/completions/passreach")));
    assert.ok(existsSync(join(prefix, "share/zsh/site-functions/_passreach")));
    assert.ok(existsSync(join(prefix, "share/fish/vendor_completions.d/passreach.fish")));
    const manifest = readFileSync(join(prefix, "share/passreach/install-manifest"), "utf8").trim().split("\n");
    assert.equal(manifest.length, 7);
    // A file of the user's in the same directories must survive the uninstall.
    writeFileSync(join(prefix, "bin", "mine"), "keep");
    const u = install(dir, ["--uninstall", "--prefix", prefix]);
    assert.equal(u.status, 0, u.stderr);
    for (const f of manifest) assert.ok(!existsSync(f), f);
    assert.equal(readFileSync(join(prefix, "bin", "mine"), "utf8"), "keep");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("install.sh refuses archives without or with a wrong checksum", () => {
  for (const opt of [{ badSum: true }, { noSum: true }]) {
    const { dir, file } = fakeArchive(opt);
    const prefix = join(dir, "prefix");
    try {
      const r = install(dir, ["--archive", file, "--prefix", prefix]);
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, opt.noSum ? /refusing an unverified archive/ : /checksum mismatch/);
      assert.ok(!existsSync(join(prefix, "bin")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("install.sh refuses archive entries outside the archive's directory", () => {
  const { dir, file } = fakeArchive({ extra: "elsewhere" });
  try {
    const r = install(dir, ["--archive", file, "--prefix", join(dir, "prefix")]);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /unexpected path in archive: elsewhere\//);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("install.sh --dry-run changes nothing and a relative prefix is refused", () => {
  const { dir, file } = fakeArchive();
  try {
    const r = install(dir, ["--archive", file, "--prefix", join(dir, "prefix"), "--service", "--dry-run"]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /\+ install -m 0755 .*bin\/passreachd/);
    assert.match(r.stdout, /seed-key/);
    assert.ok(!existsSync(join(dir, "prefix")));
    assert.ok(!existsSync(join(dir, "home/.config")));
    const rel = install(dir, ["--archive", file, "--prefix", "relative"]);
    assert.equal(rel.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the Homebrew formula pins every archive by its checksum", () => {
  const a = { label: "macos-arm64", url: "https://example.invalid/a.tar.gz", sha256: "a".repeat(64) };
  const l = { label: "linux-x86_64", url: "https://example.invalid/l.tar.gz", sha256: "b".repeat(64) };
  const f = formula("1.2.3-alpha.4", [a, l]);
  assert.match(f, /version "1\.2\.3-alpha\.4"/);
  assert.match(f, /on_macos do\n {4}on_arm do\n {6}url "https:\/\/example\.invalid\/a\.tar\.gz"\n {6}sha256 "a{64}"/);
  assert.match(f, /on_linux do\n {4}on_intel do\n {6}url "https:\/\/example\.invalid\/l\.tar\.gz"\n {6}sha256 "b{64}"/);
  assert.match(f, /--seed-key/);
  assert.match(f, /File::EXCL, 0600/);
  assert.throws(() => formula("1.0.0", []));
  assert.throws(() => formula("1.0.0", [{ ...a, sha256: "xyz" }]));
  assert.throws(() => formula("1.0.0", [{ ...a, url: 'https://x/"; system "rm' }]));
  assert.throws(() => formula('1.0.0"', [a]));
});

test("the Homebrew generator refuses an archive whose checksum file does not match", () => {
  const dir = mkdtempSync(join(tmpdir(), "pr-brew-test-"));
  try {
    const name = "passreach-1.0.0-macos-arm64.tar.gz";
    writeFileSync(join(dir, name), "archive");
    writeFileSync(join(dir, `${name}.sha256`), `${sha(Buffer.from("archive"))}  ${name}\n`);
    const ok = collect(dir, "1.0.0", "https://r.invalid/1.0.0");
    assert.equal(ok.length, 1);
    assert.equal(ok[0]?.url, `https://r.invalid/1.0.0/${name}`);
    writeFileSync(join(dir, `${name}.sha256`), `${"0".repeat(64)}  ${name}\n`);
    assert.throws(() => collect(dir, "1.0.0", undefined), /checksum mismatch/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the committed Homebrew draft is the generator's output format", () => {
  const draft = readFileSync(join(repo, "packaging/homebrew/passreach.rb"), "utf8");
  assert.ok(draft.startsWith("# SPDX-FileCopyrightText: PassReach contributors\n"));
  assert.match(draft, /class Passreach < Formula/);
  assert.match(draft, /sha256 "[0-9a-f]{64}"/);
});
