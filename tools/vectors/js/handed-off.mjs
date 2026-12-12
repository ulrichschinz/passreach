// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Third step of `just vectors` (ADR 0521, tools/vectors/README.md "Rules
// handed off by pr-format"). Usage, from the repository root:
//
//   node tools/vectors/js/handed-off.mjs [--root DIR] [--no-control]
//
// tools/vectors/handed-off-rules.json lists the rule parts pr-format leaves
// to other packages, with the owner's crate directory. The directories exist
// from the start as skeleton crates, so an owner counts as built once its
// Cargo.toml depends on pr-format (it cannot decode a chain entry or a
// commit without it) or it has a declaration file; until then it is
// reported as pending. A built owner must declare coverage in
// <dir>/handed-off-coverage.json:
//
//   {"format": "pr-handed-off-coverage/1", "package": "C-03",
//    "rules": ["chain-signature", …], "vectors": ["SignedChainEntry/…", …],
//    "tests": ["tests/handed_off.rs"]}
//
// naming every rule id and vector id the file lists for that owner, and at
// least one test file (relative to the crate) that exists. Anything missing
// fails the run, naming the ids.
//
// Negative control (skipped with --no-control): the same check on a
// temporary copy of the hand-off file in which every owner's crate depends
// on pr-format without a declaration must fail for every owner and name every
// listed id; with complete declarations it must pass.

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const FILE = "tools/vectors/handed-off-rules.json";
const FORMAT = "pr-handed-off-rules/1";
const DECLARATION = "handed-off-coverage.json";
const DECLARATION_FORMAT = "pr-handed-off-coverage/1";

function parseArgs(argv) {
  const opts = { root: resolve(here, "../../.."), control: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--root") {
      if (i + 1 >= argv.length) throw new Error("--root needs a value");
      opts.root = resolve(argv[++i]);
    } else if (a === "--no-control") opts.control = false;
    else throw new Error(`unknown argument ${a}`);
  }
  return opts;
}

/** Per owner package: {crate, dir, rules: [...], vectors: [...]}. */
export function obligations(root) {
  const doc = JSON.parse(readFileSync(join(root, FILE), "utf8"));
  if (doc.format !== FORMAT) throw new Error(`${FILE}: format must be ${FORMAT}`);
  const owners = new Map();
  for (const o of doc.owners) {
    if (!/^crates\/[a-z0-9-]+$/.test(o.dir)) throw new Error(`${FILE}: bad dir ${o.dir}`);
    owners.set(o.package, { crate: o.crate, dir: o.dir, rules: [], vectors: [] });
  }
  for (const e of doc.handed_off) {
    const o = owners.get(e.owner);
    if (!o) throw new Error(`${FILE}: ${e.rule_id}: unknown owner ${e.owner}`);
    o.rules.push(e.rule_id);
    o.vectors.push(...e.vectors);
  }
  return owners;
}

/** Whether the crate at `dir` names pr-format in its Cargo.toml. */
function usesFormat(root, dir) {
  const manifest = join(root, dir, "Cargo.toml");
  if (!existsSync(manifest)) return false;
  return /^\s*pr-format\s*(=|\.)/m.test(readFileSync(manifest, "utf8"));
}

/** Checks every owner; returns {lines, errors}. */
export function check(root) {
  const lines = [];
  const errors = [];
  for (const [pkg, o] of obligations(root)) {
    const what = `${pkg} ${o.crate}: ${o.rules.length} rules, ${o.vectors.length} vectors`;
    const path = `${o.dir}/${DECLARATION}`;
    if (!usesFormat(root, o.dir) && !existsSync(join(root, path))) {
      lines.push(`  pending ${what} (${o.dir} does not depend on pr-format yet)`);
      continue;
    }
    let d;
    try {
      d = JSON.parse(readFileSync(join(root, path), "utf8"));
    } catch (e) {
      errors.push(`${pkg}: ${o.crate} depends on pr-format but ${path} is missing or not JSON (${e.code ?? e.message}); it must cover rules ${o.rules.join(", ")} and vectors ${o.vectors.join(", ") || "(none)"}`);
      continue;
    }
    const problems = [];
    if (d.format !== DECLARATION_FORMAT) problems.push(`format must be ${DECLARATION_FORMAT}`);
    if (d.package !== pkg) problems.push(`package must be ${pkg}`);
    const has = (k) => new Set(Array.isArray(d[k]) ? d[k] : []);
    const rules = has("rules");
    const vectors = has("vectors");
    const missingRules = o.rules.filter((r) => !rules.has(r));
    const missingVectors = o.vectors.filter((v) => !vectors.has(v));
    if (missingRules.length) problems.push(`rules not covered: ${missingRules.join(", ")}`);
    if (missingVectors.length) problems.push(`vectors not covered: ${missingVectors.join(", ")}`);
    const tests = Array.isArray(d.tests) ? d.tests : [];
    if (!tests.length) problems.push("no tests named");
    for (const t of tests) {
      if (typeof t !== "string" || t.includes("..") || !existsSync(join(root, o.dir, t))) {
        problems.push(`test ${JSON.stringify(t)} does not exist in ${o.dir}`);
      }
    }
    if (problems.length) errors.push(`${pkg}: ${path}: ${problems.join("; ")}`);
    else lines.push(`  ok      ${what} covered (${path})`);
  }
  return { lines, errors };
}

/** Negative control on a temporary copy; throws if the check is blind. */
function control(root) {
  const tmp = mkdtempSync(join(tmpdir(), "pr-handed-off-"));
  try {
    mkdirSync(join(tmp, "tools/vectors"), { recursive: true });
    writeFileSync(join(tmp, FILE), readFileSync(join(root, FILE)));
    const owners = obligations(tmp);
    for (const o of owners.values()) {
      mkdirSync(join(tmp, o.dir), { recursive: true });
      writeFileSync(join(tmp, o.dir, "Cargo.toml"), `[package]\nname = "${o.crate}"\n\n[dependencies]\npr-format.workspace = true\n`);
    }
    const bare = check(tmp);
    for (const [pkg, o] of owners) {
      const msg = bare.errors.find((e) => e.startsWith(`${pkg}:`));
      if (!msg) throw new Error(`negative control: ${pkg} passed without a declaration`);
      for (const id of [...o.rules, ...o.vectors]) {
        if (!msg.includes(id)) throw new Error(`negative control: ${pkg}'s failure does not name ${id}`);
      }
    }
    for (const [pkg, o] of owners) {
      mkdirSync(join(tmp, o.dir, "tests"), { recursive: true });
      writeFileSync(join(tmp, o.dir, "tests/handed_off.rs"), "");
      const decl = { format: DECLARATION_FORMAT, package: pkg, rules: o.rules, vectors: o.vectors, tests: ["tests/handed_off.rs"] };
      writeFileSync(join(tmp, o.dir, DECLARATION), JSON.stringify(decl));
    }
    const full = check(tmp);
    if (full.errors.length) throw new Error(`negative control: complete declarations fail: ${full.errors.join("; ")}`);
    return owners.size;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { lines, errors } = check(opts.root);
  console.log(`pr-vectors handed-off: rule parts pr-format leaves to their owners (${FILE})`);
  for (const l of lines) console.log(l);
  for (const e of errors) console.error(`  FAIL    ${e}`);
  if (errors.length) {
    console.error(`pr-vectors handed-off: ${errors.length} owner(s) depend on pr-format and do not declare coverage of their handed-off rules`);
    process.exit(1);
  }
  if (opts.control) {
    const n = control(opts.root);
    console.log(`pr-vectors handed-off: passed; negative control failed each of ${n} owners without a declaration and passed with complete ones`);
  } else {
    console.log("pr-vectors handed-off: passed; negative control SKIPPED");
  }
}

main();
