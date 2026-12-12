// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Measurement control server on 127.0.0.1:47990. The test extension reads
// its config from GET /config and logs every step with POST /log. Events are
// kept in memory only.

import http from "node:http";

export const CONTROL_PORT = 47990;

export async function startControl() {
  let config = {};
  let events = [];
  const waiters = new Set();
  const server = http.createServer((req, res) => {
    const headers = { "access-control-allow-origin": "*", "cache-control": "no-store" };
    if (req.method === "GET" && req.url === "/config") {
      res.writeHead(200, { ...headers, "content-type": "application/json" });
      res.end(JSON.stringify(config));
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
    clear() {
      events = [];
    },
    get events() {
      return events;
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
