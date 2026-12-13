// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Starts the T-03 test sites (tests/sites/serve.mjs) in-process on the ports
// from ports.mjs (shiftable with F03H_PORT_OFFSET). Other worktrees on the
// same machine may be using them, so this waits until all of them (and the
// control port) are free.
//
// Some T-03 pages name the default ports in URLs (e.g. the cross-origin
// login frame of www.bank.test is https://banking.bank.test:47443/...). With
// shifted ports the harness serves a temporary copy of tests/sites in which
// :47080/:47443/:47444 are replaced by the shifted ports; tests/sites itself
// is never changed.
//
// The spike's own pages (critique round 2 probes, benign pages) live in
// spikes/f03h/sites/hosts/<host>/ under hostnames T-03 does not use
// (f03h-evil.test, f03h-benign.test) and are served as an extra host tree.

import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import { extname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { PORTS as P } from "./ports.mjs";

const ORIGINAL = resolve(import.meta.dirname, "../../../tests/sites");
/** The spike's own pages (relative URLs only, no port rewriting needed). */
export const SPIKE_HOSTS = resolve(import.meta.dirname, "../sites/hosts");
const PORTS = [P.http, P.https, P.httpsAlt, P.control];
const TEXT = new Set([".html", ".js", ".mjs", ".css", ".json", ".svg", ".txt"]);

function shiftedCopy() {
  if (P.http === 47080 && P.https === 47443 && P.httpsAlt === 47444) return null;
  // Inside the spike (gitignored), not the shared temp directory.
  const tmp = resolve(import.meta.dirname, "../.tmp");
  mkdirSync(tmp, { recursive: true });
  const dir = mkdtempSync(join(tmp, "sites-"));
  cpSync(ORIGINAL, dir, { recursive: true, filter: (src) => !src.includes("node_modules") });
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const f = join(d, name);
      if (statSync(f).isDirectory()) walk(f);
      else if (TEXT.has(extname(f))) {
        const s = readFileSync(f, "utf8");
        const t = s
          .replace(/:47443\b/g, `:${P.https}`)
          .replace(/:47444\b/g, `:${P.httpsAlt}`)
          .replace(/:47080\b/g, `:${P.http}`);
        if (t !== s) writeFileSync(f, t);
      }
    }
  };
  walk(join(dir, "hosts"));
  // Since T-03 fixed its ports (serve.mjs no longer reads T03_*_PORT), the
  // copy's server gets the shifted ports written into its PORTS constant.
  // Fail closed: never fall back to the default ports other worktrees use.
  const serve = join(dir, "serve.mjs");
  const fixed = "export const PORTS = Object.freeze({ http: 47080, https: 47443, httpsAlt: 47444 });";
  const src = readFileSync(serve, "utf8");
  if (!src.includes(fixed)) throw new Error(`cannot shift the T-03 ports: ${serve} has no line "${fixed}"`);
  writeFileSync(serve, src.replace(fixed, `export const PORTS = Object.freeze({ http: ${P.http}, https: ${P.https}, httpsAlt: ${P.httpsAlt} });`));
  return dir;
}

const copy = shiftedCopy();
/** Root of the served T-03 tree (the original, or the port-shifted copy). */
export const SITES_ROOT = copy ?? ORIGINAL;
const { start } = await import(pathToFileURL(join(SITES_ROOT, "serve.mjs")).href);

const portFree = (port) =>
  new Promise((resolve) => {
    const s = net.createServer();
    s.once("error", () => resolve(false));
    s.listen(port, "127.0.0.1", () => s.close(() => resolve(true)));
  });

export async function startSitesWhenFree({ maxWaitMs = 10 * 60 * 1000 } = {}) {
  const until = Date.now() + maxWaitMs;
  for (let i = 0; ; i++) {
    const free = await Promise.all(PORTS.map(portFree));
    if (free.every(Boolean)) {
      try {
        const sites = await start({ quiet: true, extraHostDirs: [SPIKE_HOSTS] });
        if (sites.tls) {
          return {
            ...sites,
            close: async () => {
              await sites.close();
              if (copy) rmSync(copy, { recursive: true, force: true });
            },
          };
        }
        await sites.close();
      } catch {
        // lost the race for a port; try again
      }
    }
    if (i === 0) console.log(`waiting for ports ${PORTS.join("/")} to become free ...`);
    if (Date.now() > until) throw new Error("T-03 ports stay busy");
    await new Promise((r) => setTimeout(r, 3000));
  }
}
