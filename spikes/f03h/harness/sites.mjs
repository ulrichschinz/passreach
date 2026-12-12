// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Starts the T-03 test sites (tests/sites/serve.mjs) in-process on the ports
// from ports.mjs (shiftable with F03H_PORT_OFFSET). Other worktrees on the
// same machine may be using them, so this waits until all of them (and the
// control port) are free.

import net from "node:net";
import { PORTS as P } from "./ports.mjs";
import { start } from "../../../tests/sites/serve.mjs";

const PORTS = [P.http, P.https, P.httpsAlt, P.control];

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
        const sites = await start({ quiet: true });
        if (sites.tls) return sites;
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
