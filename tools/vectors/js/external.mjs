// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Second half of `just vectors` (ADR 0010, tools/vectors/README.md
// "External harnesses"). Usage, from the repository root:
//
//   node tools/vectors/js/external.mjs --native BIN [--just JUST] [--no-run]
//
// 1. Registration check: every file below crates/*/vectors/,
//    tools/vectors/vectors/ and spec/vectors/ must be read by a registered
//    pr-vectors suite (`pr-vectors files`), be covered by an external
//    harness in tools/vectors/external.json, or be on that file's ignore
//    list with a reason. Entries that name nothing are errors too.
// 2. Runs each external harness (`just <recipe>`) in order; any failure
//    fails the script. --no-run does only step 1.

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "../../..");
const TABLE = "tools/vectors/external.json";
const TABLE_FORMAT = "pr-vectors-external/1";
/** Directories whose files must all be accounted for. */
const ROOTS = ["tools/vectors/vectors/", "spec/vectors/"];
const CRATE_ROOT = "crates/";

function parseArgs(argv) {
  const opts = { native: null, just: "just", run: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (a === "--native") opts.native = resolve(value());
    else if (a === "--just") opts.just = value();
    else if (a === "--no-run") opts.run = false;
    else throw new Error(`unknown argument ${a}`);
  }
  if (!opts.native) throw new Error("--native is required");
  return opts;
}

/** Every file below `rel` (ending in `/`), repository-relative. */
function walk(rel, out = []) {
  for (const e of readdirSync(join(repo, rel), { withFileTypes: true })) {
    const p = `${rel}${e.name}`;
    if (e.isDirectory()) walk(`${p}/`, out);
    else out.push(p);
  }
  return out;
}

function vectorFiles() {
  const roots = [...ROOTS];
  for (const e of readdirSync(join(repo, CRATE_ROOT), { withFileTypes: true })) {
    const dir = `${CRATE_ROOT}${e.name}/vectors/`;
    if (e.isDirectory() && existsSync(join(repo, dir))) roots.push(dir);
  }
  return roots.flatMap((r) => (existsSync(join(repo, r)) ? walk(r) : [])).sort();
}

function readTable() {
  const t = JSON.parse(readFileSync(join(repo, TABLE), "utf8"));
  const fail = (m) => {
    throw new Error(`${TABLE}: ${m}`);
  };
  const keys = (o, allowed, where) => {
    for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(`${where}: unknown member "${k}"`);
  };
  const text = (o, k, where) => {
    if (typeof o[k] !== "string" || o[k].trim() === "") fail(`${where}: "${k}" must be a non-empty string`);
  };
  keys(t, ["format", "description", "harnesses", "ignore"], "top level");
  if (t.format !== TABLE_FORMAT) fail(`"format" must be "${TABLE_FORMAT}"`);
  if (!Array.isArray(t.harnesses) || !Array.isArray(t.ignore)) fail(`"harnesses" and "ignore" must be arrays`);
  const names = new Set();
  t.harnesses.forEach((h, i) => {
    const where = `harness ${i}`;
    keys(h, ["name", "recipe", "covers", "why"], where);
    for (const k of ["name", "recipe", "why"]) text(h, k, where);
    if (!/^[a-z0-9][a-z0-9-]*$/.test(h.recipe)) fail(`${where}: "recipe" must be a just recipe name`);
    if (names.has(h.name)) fail(`harness "${h.name}" is listed twice`);
    names.add(h.name);
    if (!Array.isArray(h.covers) || h.covers.some((c) => typeof c !== "string")) {
      fail(`${where}: "covers" must be an array of paths`);
    }
  });
  t.ignore.forEach((g, i) => {
    keys(g, ["path", "reason"], `ignore ${i}`);
    text(g, "path", `ignore ${i}`);
    text(g, "reason", `ignore ${i}`);
  });
  return t;
}

/** A path entry claims a file if it names it, or ends in `/` and contains it. */
const claims = (entry, file) => (entry.endsWith("/") ? file.startsWith(entry) : file === entry);

function checkRegistration(opts, table) {
  const listed = spawnSync(opts.native, ["files", "--root", repo], { encoding: "utf8" });
  if (listed.error) throw listed.error;
  if (listed.status !== 0) throw new Error(`pr-vectors files failed: ${listed.stderr}`);
  const read = new Set(listed.stdout.split("\n").filter(Boolean));
  const entries = [
    ...table.harnesses.flatMap((h) => h.covers.map((path) => ({ path, by: `external harness "${h.name}"` }))),
    ...table.ignore.map((g) => ({ path: g.path, by: "ignore list" })),
  ];
  const files = vectorFiles();
  const problems = [];
  for (const f of files) {
    if (!read.has(f) && !entries.some((e) => claims(e.path, f))) {
      problems.push(
        `${f}: no suite reads it and ${TABLE} does not name it (register a suite, an external harness or an ignore entry with a reason)`,
      );
    }
  }
  for (const e of entries) {
    const exists = existsSync(join(repo, e.path)) && (e.path.endsWith("/") ? statSync(join(repo, e.path)).isDirectory() : true);
    if (!exists || !files.some((f) => claims(e.path, f))) {
      problems.push(`${TABLE}: ${e.by} names ${e.path}, which holds no vector file`);
    }
  }
  return { problems, count: files.length };
}

function runHarnesses(opts, table) {
  const results = [];
  for (const h of table.harnesses) {
    console.log(`pr-vectors external: ${h.name} (just ${h.recipe})`);
    const t0 = performance.now();
    const r = spawnSync(opts.just, [h.recipe], { cwd: repo, stdio: "inherit" });
    const ms = performance.now() - t0;
    const ok = !r.error && r.status === 0;
    results.push({ h, ok, ms, why: r.error ? String(r.error) : `exit ${r.status ?? r.signal}` });
  }
  return results;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const table = readTable();
  const { problems, count } = checkRegistration(opts, table);
  if (problems.length > 0) {
    for (const p of problems) console.error(`pr-vectors registration: ${p}`);
    process.exitCode = 1;
    return;
  }
  console.log(`pr-vectors registration: all ${count} vector files are read by a suite, an external harness or ignored`);
  if (!opts.run) return;
  const results = runHarnesses(opts, table);
  for (const r of results) {
    console.log(
      `  ${r.ok ? "ok  " : "FAIL"} ${r.h.name.padEnd(24)} ${String(Math.round(r.ms)).padStart(6)} ms  just ${r.h.recipe}${r.ok ? "" : `  (${r.why})`}`,
    );
  }
  const failed = results.filter((r) => !r.ok);
  if (failed.length > 0) {
    console.error(`pr-vectors external: failed: ${failed.map((r) => r.h.name).join(", ")}`);
    process.exitCode = 1;
  } else {
    console.log(`pr-vectors external: ${results.map((r) => r.h.name).join(", ") || "none"} passed`);
  }
}

try {
  main();
} catch (e) {
  console.error(`pr-vectors external: ${e.message}`);
  process.exitCode = 2;
}
