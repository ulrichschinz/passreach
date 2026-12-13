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
// Cargo.toml depends on pr-format in any Cargo form (it cannot decode a chain
// entry or a commit without it), it has source beyond the skeleton (any file
// under src/ other than lib.rs, a lib.rs without the skeleton line or with
// code next to it, or a tests/ directory), or it
// has a declaration file; until then it is reported as pending. A built
// owner must declare coverage in <dir>/handed-off-coverage.json:
//
//   {"format": "pr-handed-off-coverage/1", "package": "C-03",
//    "rules": ["chain-signature", …], "vectors": ["SignedChainEntry/…", …],
//    "tests": ["tests/handed_off.rs"]}
//
// naming every rule id and vector id the file lists for that owner, and at
// least one test file (relative to the crate) that exists. The named test
// files together must hold a `#[test]` and either read handed-off-rules.json
// (the data-driven test) or name every listed vector id. Anything missing
// fails the run, naming the ids. This proves bookkeeping, not rejection:
// the owner's critique checks that its tests really reject the vectors.
//
// Negative control (skipped with --no-control), on temporary copies of the
// hand-off file: every owner's crate depending on pr-format in each Cargo
// form (plain key, `.workspace`, table header, renamed with `package`,
// target-specific as table header, inline table or dotted key,
// build-dependency, dev-dependency, a path to the crate) or having each kind of non-skeleton
// source (an extra file under src/, lib.rs without the skeleton line, code
// next to it, a tests/ directory), without a declaration, must fail for
// every owner and name every listed id; a declaration whose test file is
// empty must fail, and so must one whose #[test] names no vector or all but
// the last, naming the missing ones; complete declarations must pass.

import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

/**
 * Whether a Cargo.toml text depends on pr-format, in any section and any
 * Cargo form: `pr-format = …`, `pr-format.workspace = true`, a quoted key,
 * the key after a dot or inside an inline table (`dependencies.pr-format =
 * …` or `dependencies = { pr-format = … }` under `[target.…]`), a
 * `[…dependencies.pr-format]` table (also under `target.…`), a renamed
 * dependency (`x = { package = "pr-format" }`, `package = "pr-format"`
 * inside its own table) or a path to the crate. Deliberately broad: a
 * false "depends" only asks for the declaration early.
 */
export function manifestUsesFormat(text) {
  const lines = text.split("\n").map((l) => l.replace(/#.*$/, ""));
  const body = lines.join("\n");
  return (
    /(^|[{,.])\s*["']?pr[-_]format["']?\s*(=|\.)/m.test(body) ||
    /^\s*\[[^\]]*\.\s*["']?pr[-_]format["']?\s*\]/m.test(body) ||
    /\bpackage\s*=\s*["']pr-format["']/.test(body) ||
    /\bpath\s*=\s*["'][^"']*\bpr-format\/?["']/.test(body)
  );
}

/** Whether the crate at `dir` names pr-format in its Cargo.toml. */
function usesFormat(root, dir) {
  const manifest = join(root, dir, "Cargo.toml");
  if (!existsSync(manifest)) return false;
  return manifestUsesFormat(readFileSync(manifest, "utf8"));
}

/** The marker line of a skeleton crate's src/lib.rs. */
const SKELETON = "Skeleton only; the implementation arrives with its work package.";

/** Files below `dir` (relative paths), depth-first. */
function filesBelow(dir, rel = "") {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) out.push(...filesBelow(join(dir, e.name), r));
    else out.push(r);
  }
  return out;
}

/**
 * Whether a lib.rs is still the skeleton: it holds the marker line, and
 * apart from `//` comments and blank lines only inner attributes
 * (`#![forbid(unsafe_code)]`). Any item next to the marker is real source.
 */
export function isSkeletonLib(text) {
  if (!text.includes(SKELETON)) return false;
  return text
    .split("\n")
    .map((l) => l.replace(/\/\/.*$/, "").trim())
    .filter(Boolean)
    .every((l) => /^#!\[[^\]]*\]$/.test(l));
}

/**
 * Whether the crate at `dir` has source beyond its skeleton: any file under
 * src/ other than lib.rs, a lib.rs that is not the skeleton (marker gone or
 * code next to it), or a tests/ directory.
 */
function hasRealSource(root, dir) {
  const src = join(root, dir, "src");
  const files = filesBelow(src);
  if (files.some((f) => f !== "lib.rs")) return true;
  if (files.includes("lib.rs") && !isSkeletonLib(readFileSync(join(src, "lib.rs"), "utf8"))) return true;
  return existsSync(join(root, dir, "tests"));
}

/** Checks every owner; returns {lines, errors}. */
export function check(root) {
  const lines = [];
  const errors = [];
  for (const [pkg, o] of obligations(root)) {
    const what = `${pkg} ${o.crate}: ${o.rules.length} rules, ${o.vectors.length} vectors`;
    const path = `${o.dir}/${DECLARATION}`;
    const uses = usesFormat(root, o.dir);
    const real = hasRealSource(root, o.dir);
    if (!uses && !real && !existsSync(join(root, path))) {
      lines.push(`  pending ${what} (${o.dir} is a skeleton and does not depend on pr-format)`);
      continue;
    }
    const why = uses ? "depends on pr-format" : real ? "has source beyond the skeleton" : "has a declaration";
    let d;
    try {
      d = JSON.parse(readFileSync(join(root, path), "utf8"));
    } catch (e) {
      errors.push(`${pkg}: ${o.crate} ${why} but ${path} is missing or not JSON (${e.code ?? e.message}); it must cover rules ${o.rules.join(", ")} and vectors ${o.vectors.join(", ") || "(none)"}`);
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
    let text = "";
    for (const t of tests) {
      if (typeof t !== "string" || t.includes("..") || !existsSync(join(root, o.dir, t))) {
        problems.push(`test ${JSON.stringify(t)} does not exist in ${o.dir}`);
      } else {
        text += `${readFileSync(join(root, o.dir, t), "utf8")}\n`;
      }
    }
    if (tests.length && !/#\[test\]/.test(text)) problems.push("the named test files hold no #[test]");
    if (tests.length && !text.includes("handed-off-rules.json")) {
      const unnamed = o.vectors.filter((v) => !text.includes(v));
      if (unnamed.length) {
        problems.push(`the named test files neither read handed-off-rules.json nor name vectors ${unnamed.join(", ")}`);
      }
    }
    if (problems.length) errors.push(`${pkg}: ${path}: ${problems.join("; ")}`);
    else lines.push(`  ok      ${what} covered (${path})`);
  }
  return { lines, errors };
}

/** The forms of a Cargo.toml that depend on pr-format, for the control. */
function controlManifests(crate) {
  const head = `[package]\nname = "${crate}"\n\n`;
  return {
    "workspace key": `${head}[dependencies]\npr-format.workspace = true\n`,
    "plain key": `${head}[dependencies]\npr-format = { path = "../pr-format" }\n`,
    "table header": `${head}[dependencies.pr-format]\nworkspace = true\n`,
    renamed: `${head}[dependencies]\npr_format = { package = "pr-format", workspace = true }\n`,
    "renamed table": `${head}[dependencies.fmt]\npackage = "pr-format"\nworkspace = true\n`,
    "target-specific": `${head}[target.'cfg(unix)'.dependencies.pr-format]\nworkspace = true\n`,
    "target inline table": `${head}[target.'cfg(unix)']\ndependencies = { pr-format = { workspace = true } }\n`,
    "target dotted key": `${head}[target.'cfg(unix)']\ndependencies.pr-format.workspace = true\n`,
    "build-dependency": `${head}[build-dependencies]\npr-format = { workspace = true }\n`,
    "dev-dependency": `${head}[dev-dependencies]\n"pr-format" = { workspace = true }\n`,
    // Cargo rejects a path whose package name differs from the key, but the
    // check stays broad: a path to the crate counts as the dependency.
    "path to the crate": `${head}[dependencies.fmt]\npath = "../pr-format"\n`,
  };
}

/** A fresh temporary copy of the hand-off file; returns [dir, owners]. */
function tempCopy(root) {
  const tmp = mkdtempSync(join(tmpdir(), "pr-handed-off-"));
  mkdirSync(join(tmp, "tools/vectors"), { recursive: true });
  writeFileSync(join(tmp, FILE), readFileSync(join(root, FILE)));
  const owners = obligations(tmp);
  for (const o of owners.values()) mkdirSync(join(tmp, o.dir, "src"), { recursive: true });
  return [tmp, owners];
}

/** Every owner fails and its failure names every listed id. */
function expectAllFail(tmp, owners, label) {
  const r = check(tmp);
  for (const [pkg, o] of owners) {
    const msg = r.errors.find((e) => e.startsWith(`${pkg}:`));
    if (!msg) throw new Error(`negative control (${label}): ${pkg} passed without a declaration`);
    for (const id of [...o.rules, ...o.vectors]) {
      if (!msg.includes(id)) throw new Error(`negative control (${label}): ${pkg}'s failure does not name ${id}`);
    }
  }
}

/** A skeleton lib.rs of the shape the repository's skeleton crates have. */
function skeletonLib(crate) {
  return `// SPDX-License-Identifier: MPL-2.0\n\n//! ${crate}.\n//!\n//! ${SKELETON}\n\n#![forbid(unsafe_code)]\n`;
}

/** The ways a crate can have source beyond the skeleton, for the control. */
const REAL_SOURCE = {
  "extra source file": (d) => {
    writeFileSync(join(d, "src/lib.rs"), "pub mod chain;\n");
    writeFileSync(join(d, "src/chain.rs"), "");
  },
  "lib.rs without the skeleton line": (d, crate) => {
    writeFileSync(join(d, "src/lib.rs"), `//! ${crate}.\n\n#![forbid(unsafe_code)]\n`);
  },
  "code next to the skeleton line": (d, crate) => {
    writeFileSync(join(d, "src/lib.rs"), `${skeletonLib(crate)}\npub fn verify_chain() {}\n`);
  },
  "tests directory": (d, crate) => {
    writeFileSync(join(d, "src/lib.rs"), skeletonLib(crate));
    mkdirSync(join(d, "tests"));
  },
};

/** Negative control on temporary copies; throws if the check is blind. */
function control(root) {
  const tmps = [];
  const copy = () => {
    const [tmp, owners] = tempCopy(root);
    tmps.push(tmp);
    return [tmp, owners];
  };
  try {
    // A pure skeleton is pending, not failed.
    {
      const [tmp, owners] = copy();
      for (const o of owners.values()) {
        writeFileSync(join(tmp, o.dir, "Cargo.toml"), `[package]\nname = "${o.crate}"\n`);
        writeFileSync(join(tmp, o.dir, "src/lib.rs"), skeletonLib(o.crate));
      }
      const r = check(tmp);
      if (r.errors.length || r.lines.filter((l) => l.includes("pending")).length !== owners.size) {
        throw new Error(`negative control: skeleton crates are not reported as pending: ${r.errors.join("; ")}`);
      }
    }
    // Each Cargo form of the dependency, without a declaration, fails.
    const forms = Object.keys(controlManifests("x"));
    for (const form of forms) {
      const [tmp, owners] = copy();
      for (const o of owners.values()) {
        writeFileSync(join(tmp, o.dir, "Cargo.toml"), controlManifests(o.crate)[form]);
        writeFileSync(join(tmp, o.dir, "src/lib.rs"), skeletonLib(o.crate));
      }
      expectAllFail(tmp, owners, form);
    }
    // Each kind of source beyond the skeleton, without the dependency, fails.
    for (const [kind, make] of Object.entries(REAL_SOURCE)) {
      const [tmp, owners] = copy();
      for (const o of owners.values()) {
        writeFileSync(join(tmp, o.dir, "Cargo.toml"), `[package]\nname = "${o.crate}"\n`);
        make(join(tmp, o.dir), o.crate);
      }
      expectAllFail(tmp, owners, kind);
    }
    // Declarations, on crates with the dependency and real source.
    const [tmp, owners] = copy();
    const declare = (body) => {
      for (const [pkg, o] of owners) {
        writeFileSync(join(tmp, o.dir, "Cargo.toml"), controlManifests(o.crate)["workspace key"]);
        REAL_SOURCE["extra source file"](join(tmp, o.dir), o.crate);
        mkdirSync(join(tmp, o.dir, "tests"), { recursive: true });
        writeFileSync(join(tmp, o.dir, "tests/handed_off.rs"), body(o));
        const decl = { format: DECLARATION_FORMAT, package: pkg, rules: o.rules, vectors: o.vectors, tests: ["tests/handed_off.rs"] };
        writeFileSync(join(tmp, o.dir, DECLARATION), JSON.stringify(decl));
      }
      return check(tmp);
    };
    // An empty test file fails.
    const empty = declare(() => "");
    for (const pkg of owners.keys()) {
      if (!empty.errors.some((e) => e.startsWith(`${pkg}:`) && e.includes("no #[test]"))) {
        throw new Error(`negative control: ${pkg} passed with an empty test file`);
      }
    }
    // A #[test] that neither reads the file nor names the vectors fails,
    // and so does one that names all vectors but the last; each failure
    // names the vectors left out.
    const partial = [
      ["names no vector", () => [], (o) => o.vectors],
      ["omits the last vector", (o) => o.vectors.slice(0, -1), (o) => o.vectors.slice(-1)],
    ];
    for (const [label, named, missing] of partial) {
      const r = declare((o) => `#[test]\nfn handed_off() { for _ in [${named(o).map((v) => JSON.stringify(v)).join(", ")}] {} }\n`);
      for (const [pkg, o] of owners) {
        const msg = r.errors.find((e) => e.startsWith(`${pkg}:`) && e.includes("neither read handed-off-rules.json"));
        if (!msg) throw new Error(`negative control: ${pkg} passed with a test that ${label}`);
        for (const v of missing(o)) {
          if (!msg.includes(v)) throw new Error(`negative control (test that ${label}): ${pkg}'s failure does not name ${v}`);
        }
      }
    }
    // Complete declarations pass: one owner's test reads the file, the
    // other names every vector.
    let i = 0;
    const full = declare((o) => (i++ % 2 === 0
      ? `#[test]\nfn handed_off() { let _ = include_str!("../../../tools/vectors/handed-off-rules.json"); }\n`
      : `#[test]\nfn handed_off() { for _ in [${o.vectors.map((v) => JSON.stringify(v)).join(", ")}] {} }\n`));
    if (full.errors.length) throw new Error(`negative control: complete declarations fail: ${full.errors.join("; ")}`);
    return { owners: owners.size, forms: forms.length, sources: Object.keys(REAL_SOURCE).length };
  } finally {
    for (const t of tmps) rmSync(t, { recursive: true, force: true });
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
    console.log(`pr-vectors handed-off: passed; negative control failed each of ${n.owners} owners without a declaration (${n.forms} Cargo forms of the dependency, ${n.sources} kinds of source beyond the skeleton) or with an empty test file or a test that names too few vectors, and passed with complete ones`);
  } else {
    console.log("pr-vectors handed-off: passed; negative control SKIPPED");
  }
}

main();
