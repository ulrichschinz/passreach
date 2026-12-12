// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Runs the vector suites on every target and compares the reports
// (ADR 0010). Usage, from the repository root (`just vectors` does this):
//
//   node tools/vectors/js/run.mjs [--targets native,node,chromium,firefox]
//        [--native BIN] [--wasm FILE] [--suite NAME]... [--no-control]
//
// Targets:
//   native    the native binary, reading the files from disk, and a second
//             time reading the same files from a bundle on stdin
//   node      the wasm32-wasip1 build in Node, through wasi.mjs
//   chromium  the same wasm in headless Chromium (Playwright), same host code
//   firefox   the same wasm in headless Firefox (Playwright), same host code
//
// Passes only if every target reports success and every report is
// byte-identical to the native one. Then the negative control runs on every
// target: one expected digest of the example suite is corrupted, and each
// target must report exactly that case as failed and nothing else, so a
// driver that silently ignored failures, or that did not pass the files
// through, cannot pass. The bundle-fed targets get the corrupted file in the
// bundle; native (disk) reads a copy of every input file from a temporary
// directory in which the example file is the corrupted one.
//
// The browsers are Playwright's, from apps/extension (one pinned Playwright
// for the repository, installed by `just ext-browsers`). The page is served
// by request interception, so no port is opened.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runWasi } from "./wasi.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "../../..");
const ALL_TARGETS = ["native", "node", "chromium", "firefox"];
const CONTROL_FILE = "tools/vectors/vectors/example-sha2.json";
const CONTROL_SUITE = "example/sha2";
const CONTROL_CASE = "sha-256/abc";

function parseArgs(argv) {
  const opts = {
    targets: ALL_TARGETS,
    native: join(repo, "target/debug/pr-vectors"),
    wasm: join(repo, "target/wasm32-wasip1/release/pr-vectors.wasm"),
    suites: [],
    control: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (a === "--targets") opts.targets = value().split(",").filter(Boolean);
    else if (a === "--native") opts.native = resolve(value());
    else if (a === "--wasm") opts.wasm = resolve(value());
    else if (a === "--suite") opts.suites.push(value());
    else if (a === "--no-control") opts.control = false;
    else throw new Error(`unknown argument ${a}`);
  }
  for (const t of opts.targets) {
    if (!ALL_TARGETS.includes(t)) throw new Error(`unknown target ${t}`);
  }
  if (opts.targets.length === 0) throw new Error("no targets");
  return opts;
}

function native(bin, args, stdin) {
  const t0 = performance.now();
  const r = spawnSync(bin, args, {
    cwd: repo,
    input: stdin,
    maxBuffer: 256 * 1024 * 1024,
    encoding: "utf8",
  });
  if (r.error) throw r.error;
  return { code: r.status, trap: r.signal, stdout: r.stdout, stderr: r.stderr, ms: performance.now() - t0 };
}

/** Bundle text holding every input file, optionally with one file replaced. */
function makeBundle(files, replace = {}) {
  const map = {};
  for (const f of files) map[f] = replace[f] ?? readFileSync(join(repo, f), "utf8");
  return JSON.stringify({ format: "pr-vectors-bundle/1", files: map });
}

/** The example file with the expected digest of CONTROL_CASE changed. */
function corruptedControl() {
  const doc = JSON.parse(readFileSync(join(repo, CONTROL_FILE), "utf8"));
  const c = doc.cases.find((x) => x.id === CONTROL_CASE);
  if (!c) throw new Error(`${CONTROL_FILE} has no case ${CONTROL_CASE}`);
  const d = c.digest_hex;
  c.digest_hex = (d[0] === "0" ? "1" : "0") + d.slice(1);
  return `${JSON.stringify(doc, null, 2)}\n`;
}

/** Runs native (disk) on a temporary copy of the input files with the
 * corrupted example file, so the disk path has a negative control too. */
function nativeDiskControl(bin, files, runArgs) {
  const dir = mkdtempSync(join(tmpdir(), "pr-vectors-control-"));
  try {
    for (const f of files) {
      mkdirSync(dirname(join(dir, f)), { recursive: true });
      writeFileSync(join(dir, f), f === CONTROL_FILE ? corruptedControl() : readFileSync(join(repo, f)));
    }
    return native(bin, [...runArgs, "--root", dir]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const PAGE_ORIGIN = "http://vectors.passreach.test";

async function browserRun(name, launch, wasmBytes, bundles, args) {
  const browser = await launch();
  try {
    const page = await browser.newPage();
    const wasiSource = readFileSync(join(here, "wasi.mjs"), "utf8");
    await page.route(`${PAGE_ORIGIN}/**`, (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/") {
        return route.fulfill({ contentType: "text/html", body: "<!doctype html><title>pr-vectors</title>" });
      }
      if (path === "/wasi.mjs") return route.fulfill({ contentType: "text/javascript", body: wasiSource });
      if (path === "/pr-vectors.wasm") {
        return route.fulfill({ contentType: "application/wasm", body: wasmBytes });
      }
      return route.fulfill({ status: 404, body: "" });
    });
    await page.goto(`${PAGE_ORIGIN}/`);
    const version = browser.version();
    const results = [];
    for (const bundle of bundles) {
      results.push(
        await page.evaluate(
          async ({ bundle, args }) => {
            const { runWasi } = await import("/wasi.mjs");
            const wasm = await (await fetch("/pr-vectors.wasm")).arrayBuffer();
            return runWasi(wasm, { args, stdin: new TextEncoder().encode(bundle) });
          },
          { bundle, args },
        ),
      );
    }
    return { version: `${name} ${version}`, results };
  } finally {
    await browser.close();
  }
}

function loadPlaywright() {
  const req = createRequire(join(repo, "apps/extension/package.json"));
  try {
    return req("@playwright/test");
  } catch {
    throw new Error("Playwright is missing: run `just ext-browsers` first");
  }
}

function firefoxExecutable() {
  // ADR 0008: on macOS Playwright's Firefox runs through a wrapper.
  const mac = join(repo, "target/playwright-firefox-macos/firefox");
  if (process.platform !== "darwin") return undefined;
  if (!existsSync(mac)) throw new Error(`${mac} is missing: run \`just ext-browsers\` first`);
  return mac;
}

/** Checks a report text; returns a problem description or null. */
function judge(label, r, want, control) {
  if (r.trap) return `${label}: trapped: ${r.trap}\n${r.stderr}`;
  if (control) {
    if (r.code !== 1) return `${label}: negative control exited ${r.code}, expected 1\n${r.stderr}`;
    let rep;
    try {
      rep = JSON.parse(r.stdout);
    } catch {
      return `${label}: negative control printed no JSON report\n${r.stderr}`;
    }
    const bad = rep.suites.filter((s) => !s.ok);
    const ok =
      bad.length === 1 &&
      bad[0].suite === CONTROL_SUITE &&
      bad[0].error === null &&
      bad[0].failures.length === 1 &&
      bad[0].failures[0].id === CONTROL_CASE;
    return ok ? null : `${label}: negative control reported ${JSON.stringify(bad)}`;
  }
  if (r.code !== 0) return `${label}: exited ${r.code}\n${r.stderr}${r.stdout}`;
  if (r.stdout !== want) return `${label}: report differs from the native report`;
  return null;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const suiteArgs = opts.suites.flatMap((s) => ["--suite", s]);
  if (!existsSync(opts.native)) throw new Error(`${opts.native} is missing (cargo build -p pr-vectors)`);
  const listed = native(opts.native, ["files", "--root", repo, ...suiteArgs]);
  if (listed.code !== 0) throw new Error(`listing the input files failed: ${listed.stderr}`);
  const files = listed.stdout.split("\n").filter(Boolean);
  const bundle = makeBundle(files);
  const bundles = [bundle];
  if (opts.control) {
    if (!files.includes(CONTROL_FILE)) throw new Error(`the negative control needs suite ${CONTROL_SUITE}`);
    bundles.push(makeBundle(files, { [CONTROL_FILE]: corruptedControl() }));
  }

  // The reference: native, files from disk.
  const runArgs = ["run", "--json", ...suiteArgs];
  const ref = native(opts.native, [...runArgs, "--root", repo]);
  const problems = [];
  const rows = [];
  const p = judge("native (disk)", ref, ref.stdout, false);
  if (p) problems.push(p);
  let diskControl = null;
  if (opts.control) {
    const c = judge("native (disk) control", nativeDiskControl(opts.native, files, runArgs), ref.stdout, true);
    if (c) problems.push(c);
    diskControl = !c;
  }
  rows.push({ label: "native (disk)", version: `${process.platform}-${process.arch}`, ok: !p, ms: ref.ms, control: diskControl });
  let refReport = null;
  try {
    refReport = JSON.parse(ref.stdout);
  } catch {
    problems.push("native (disk): no JSON report");
  }

  const record = (label, version, results) => {
    results.forEach((r, i) => {
      const control = i === 1;
      const problem = judge(`${label}${control ? " control" : ""}`, r, ref.stdout, control);
      if (problem) problems.push(problem);
      if (!control) rows.push({ label, version, ok: !problem, ms: r.ms });
      else rows.find((x) => x.label === label).control = !problem;
    });
  };

  for (const target of opts.targets) {
    if (target === "native") {
      const results = bundles.map((b) => native(opts.native, [...runArgs, "--bundle-stdin"], b));
      record("native (bundle)", `${process.platform}-${process.arch}`, results);
    } else if (target === "node") {
      const wasm = new WebAssembly.Module(readFileSync(opts.wasm));
      const results = [];
      for (const b of bundles) {
        results.push(
          await runWasi(wasm, {
            args: ["pr-vectors", ...runArgs, "--bundle-stdin"],
            stdin: new TextEncoder().encode(b),
          }),
        );
      }
      record("node wasm32-wasip1", `Node ${process.version}`, results);
    } else {
      const pw = loadPlaywright();
      const wasmBytes = readFileSync(opts.wasm);
      const launch =
        target === "chromium"
          ? () => pw.chromium.launch({ headless: true })
          : () => pw.firefox.launch({ headless: true, executablePath: firefoxExecutable() });
      const args = ["pr-vectors", ...runArgs, "--bundle-stdin"];
      const { version, results } = await browserRun(target, launch, wasmBytes, bundles, args);
      record(`${target} wasm32-wasip1`, version, results);
    }
  }

  const cases = refReport ? refReport.cases : "?";
  const suites = refReport ? refReport.suites.map((s) => `${s.suite} (${s.cases})`).join(", ") : "?";
  console.log(`pr-vectors: ${suites}; ${cases} cases`);
  for (const r of rows) {
    const control =
      !opts.control ? "no control" : r.control ? "control ok" : "CONTROL FAIL";
    console.log(
      `  ${r.ok ? "ok  " : "FAIL"} ${r.label.padEnd(24)} ${String(Math.round(r.ms)).padStart(6)} ms  ${control}  ${r.version}`,
    );
  }
  if (problems.length > 0) {
    for (const p of problems) console.error(`pr-vectors: ${p}`);
    process.exitCode = 1;
  } else {
    const ran = rows.map((r) => r.label).join(", ");
    const control = opts.control
      ? "negative control failed exactly the corrupted case on each"
      : "negative control SKIPPED (--no-control)";
    console.log(`pr-vectors: ${ran} passed with identical reports; ${control}`);
  }
}

main().catch((e) => {
  console.error(`pr-vectors: ${e.message}`);
  process.exitCode = 2;
});
