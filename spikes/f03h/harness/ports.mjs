// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Ports used by one measurement run. Other worktrees on the same machine
// may run the T-03 sites on their default ports (47080/47443/47444), so the
// whole set can be shifted with F03H_PORT_OFFSET (e.g. 1700 -> 48780,
// 49143, 49144, control 49690, Firefox RDP 49691, Chromium CDP 49692).
//
// This module must be evaluated before tests/sites/serve.mjs, which reads
// T03_*_PORT when it is first imported; every harness module that imports
// serve.mjs imports this module first.

const offset = Number(process.env.F03H_PORT_OFFSET ?? 0);
if (!Number.isInteger(offset) || offset < 0 || offset > 10000) {
  throw new Error(`F03H_PORT_OFFSET must be an integer 0..10000, got ${process.env.F03H_PORT_OFFSET}`);
}

export const PORTS = {
  http: 47080 + offset,
  https: 47443 + offset,
  httpsAlt: 47444 + offset,
  control: 47990 + offset,
  rdp: 47991 + offset,
  cdp: 47992 + offset,
};

process.env.T03_HTTP_PORT = String(PORTS.http);
process.env.T03_HTTPS_PORT = String(PORTS.https);
process.env.T03_HTTPS_ALT_PORT = String(PORTS.httpsAlt);
