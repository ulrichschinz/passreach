// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Helpers shared by the Chrome and Firefox runners.

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { homedir, tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const here = dirname(fileURLToPath(import.meta.url));
export const spikeDir = resolve(here, "..");
export const repoDir = resolve(spikeDir, "../..");
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Copies ext/ into a fresh directory with the browser's manifest, optionally
// patched (for example a higher version to simulate an update).
export function buildExtension(browser, outDir, patch = {}) {
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  const src = join(spikeDir, "ext");
  for (const f of readdirSync(src)) {
    if (f.startsWith("manifest.")) continue;
    if (browser === "firefox" && f.startsWith("offscreen")) continue;
    cpSync(join(src, f), join(outDir, f));
  }
  const manifest = { ...JSON.parse(readFileSync(join(src, `manifest.${browser}.json`), "utf8")), ...patch };
  writeFileSync(join(outDir, "manifest.json"), JSON.stringify(manifest, null, 2));
  return outDir;
}

export function tempDir(prefix) {
  return mkdtempSync(join(tmpdir(), `f03g-${prefix}-`));
}

// A plain HTTP page on 127.0.0.1 for the content-script test.
export async function startPageServer() {
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end("<!doctype html><title>f03g page</title><p>page for the content script</p>");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}/`, close: () => new Promise((r) => server.close(r)) };
}

export const newMarker = (label) => `F03G${label}${randomBytes(12).toString("hex")}`;

// Searches every regular file below `dir` for each needle. Needles are
// strings (searched as UTF-8/ASCII and as UTF-16LE) or Buffers (raw bytes).
// Returns { needleName: [relative paths] } plus the number of files read.
export function searchTree(dir, needles) {
  const pats = Object.entries(needles).map(([name, n]) => {
    const forms = Buffer.isBuffer(n) ? [n] : [Buffer.from(n, "utf8"), Buffer.from(n, "utf16le")];
    return { name, forms };
  });
  const hits = Object.fromEntries(pats.map((p) => [p.name, []]));
  let files = 0;
  let bytes = 0;
  const walk = (d) => {
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) {
        let buf;
        try {
          if (statSync(p).size > 512 * 1024 * 1024) continue;
          buf = readFileSync(p);
        } catch {
          continue;
        }
        // Firefox keeps session-restore and similar files as mozLz4; search
        // their decompressed content too.
        if (buf.subarray(0, 8).toString("latin1") === "mozLz40\0") {
          try {
            buf = Buffer.concat([buf, lz4Block(buf.subarray(12), buf.readUInt32LE(8))]);
          } catch {
            // keep the raw bytes
          }
        }
        files += 1;
        bytes += buf.length;
        for (const { name, forms } of pats) {
          if (forms.some((f) => buf.indexOf(f) !== -1)) hits[name].push(relative(dir, p));
        }
      }
    }
  };
  walk(dir);
  return { hits, files, bytes };
}

// LZ4 block decompression (enough for mozLz4 files).
function lz4Block(src, size) {
  const out = Buffer.alloc(size);
  let i = 0;
  let o = 0;
  while (i < src.length) {
    const token = src[i++];
    let lit = token >> 4;
    if (lit === 15) for (let b = 255; b === 255; lit += b) b = src[i++];
    src.copy(out, o, i, i + lit);
    i += lit;
    o += lit;
    if (i >= src.length) break;
    const off = src[i] | (src[i + 1] << 8);
    i += 2;
    let len = token & 15;
    if (len === 15) for (let b = 255; b === 255; len += b) b = src[i++];
    len += 4;
    for (let k = 0; k < len; k++) out[o + k] = out[o - off + k];
    o += len;
  }
  return out.subarray(0, o);
}

// Process tree below the process whose command line contains `needle`
// (the profile path, which is unique per run). Returns RSS in KiB per pid.
export function processTree(needle) {
  const out = execFileSync("ps", ["-axww", "-o", "pid=,ppid=,rss=,command="], { encoding: "utf8" });
  const procs = out
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const m = l.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/);
      return m ? { pid: +m[1], ppid: +m[2], rssKiB: +m[3], command: m[4] } : null;
    })
    .filter(Boolean);
  const roots = procs.filter((p) => p.command.includes(needle));
  const rootPids = new Set(roots.map((r) => r.pid));
  // The main process is the root whose parent is not itself a root.
  const main = roots.find((r) => !rootPids.has(r.ppid));
  if (!main) return [];
  const tree = [main];
  const seen = new Set([main.pid]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const p of procs) {
      if (!seen.has(p.pid) && seen.has(p.ppid)) {
        tree.push(p);
        seen.add(p.pid);
        grew = true;
      }
    }
  }
  return tree;
}

export function stats(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const q = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return {
    n: s.length,
    min: +s[0].toFixed(1),
    median: +q(0.5).toFixed(1),
    p90: +q(0.9).toFixed(1),
    max: +s[s.length - 1].toFixed(1),
  };
}

export function saveResults(name, data) {
  // `name` may contain a subdirectory (round2/chrome).
  const p = join(spikeDir, "results", `${name}.json`);
  mkdirSync(dirname(p), { recursive: true });
  // Home and temp paths are replaced so that results carry no local user name.
  const text = JSON.stringify(data, null, 2).replaceAll(homedir(), "~").replaceAll(tmpdir(), "$TMPDIR");
  writeFileSync(p, `${text}\n`);
  return p;
}

export function log(...args) {
  process.stdout.write(`[${new Date().toISOString().slice(11, 19)}] ${args.join(" ")}\n`);
}
