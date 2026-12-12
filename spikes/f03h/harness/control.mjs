// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Measurement control server on 127.0.0.1 (port from ports.mjs). The test
// extension reads its config from GET /config, logs every step with
// POST /log and polls GET /cmd for test commands (e.g. "open the popup the
// way the toolbar does"). Events are kept in memory only.
//
// Only the test extension may talk to it (critique m3): every request must
// carry the per-run token as `?t=` (build.mjs writes it into the extension's
// run.js for each run; a query parameter keeps the requests "simple", so no
// CORS preflight is needed), and a request with an Origin header must come
// from an extension origin (the browser sets Origin, a page cannot forge
// it). CORS headers are sent only to extension origins.

import http from "node:http";
import { PORTS } from "./ports.mjs";

export const CONTROL_PORT = PORTS.control;

const EXTENSION_ORIGIN = /^(chrome-extension|moz-extension):\/\/[a-z0-9-]+$/i;

export async function startControl({ token }) {
  if (!token || token.length < 16) throw new Error("control server needs a per-run token");
  let config = {};
  let events = [];
  let cmds = [];
  const rejected = [];
  const waiters = new Set();
  const server = http.createServer((req, res) => {
    const headers = { "cache-control": "no-store" };
    const origin = req.headers.origin;
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.searchParams.get("t") !== token || (origin !== undefined && !EXTENSION_ORIGIN.test(origin))) {
      rejected.push({ t: Date.now(), method: req.method, path: url.pathname, origin: origin ?? null, hasToken: url.searchParams.has("t") });
      req.resume();
      res.writeHead(403, headers);
      res.end();
      return;
    }
    if (origin) headers["access-control-allow-origin"] = origin;
    req.url = url.pathname;
    if (req.method === "GET" && req.url === "/config") {
      res.writeHead(200, { ...headers, "content-type": "application/json" });
      res.end(JSON.stringify(config));
      return;
    }
    if (req.method === "GET" && req.url === "/cmd") {
      res.writeHead(200, { ...headers, "content-type": "application/json" });
      res.end(JSON.stringify(cmds));
      cmds = [];
      return;
    }
    if (req.method === "POST" && req.url === "/log") {
      let body = "";
      req.setEncoding("utf8");
      req.on("data", (c) => {
        body += c;
        if (body.length > 1e6) req.destroy();
      });
      req.on("end", () => {
        try {
          const ev = JSON.parse(body);
          ev.rx = Date.now();
          events.push(ev);
          for (const w of waiters) w();
        } catch {
          // ignore malformed log lines
        }
        res.writeHead(204, headers);
        res.end();
      });
      return;
    }
    res.writeHead(404, headers);
    res.end();
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(CONTROL_PORT, "127.0.0.1", resolve);
  });
  return {
    setConfig(c) {
      config = c;
    },
    get config() {
      return config;
    },
    /** Queue a command for the background (it polls /cmd). */
    command(c) {
      cmds.push(c);
    },
    clear() {
      events = [];
      rejected.length = 0;
    },
    get events() {
      return events;
    },
    /** Requests refused for a missing/wrong token or a non-extension Origin. */
    get rejected() {
      return rejected;
    },
    /** Resolves with the first event matching pred, or null after ms. */
    waitFor(pred, ms) {
      const hit = events.find(pred);
      if (hit) return Promise.resolve(hit);
      return new Promise((resolve) => {
        const check = () => {
          const e = events.find(pred);
          if (e) done(e);
        };
        const done = (v) => {
          clearTimeout(timer);
          waiters.delete(check);
          resolve(v);
        };
        const timer = setTimeout(() => done(null), ms);
        waiters.add(check);
      });
    },
    close: () =>
      new Promise((r) => {
        server.closeAllConnections?.();
        server.close(() => r());
      }),
  };
}
