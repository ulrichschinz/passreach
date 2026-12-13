// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Unit test of extension/origin.js (R-B6, critique round 4 n3): every term
// of the cross-origin rule, including the fail-closed ones that no page can
// reach end to end (both origins unknown in the same way). Run with
// `node harness/unit.mjs` (also `npm run unit`); exits 1 on a failure.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import vm from "node:vm";

const ctx = vm.createContext({});
vm.runInContext(readFileSync(join(import.meta.dirname, "..", "extension", "origin.js"), "utf8"), ctx);
const xo = ctx.F03H_crossOriginTarget;

const A = "https://login.shop.test:47643";
const B = "https://banking.bank.test:47643";
const rows = [
  // [target, topOrigin, expected, what]
  [null, A, false, "no target"],
  [{ frameId: 0, origin: B }, A, false, "top frame is never cross-origin"],
  [{ frameId: 3, origin: A }, A, false, "same origin"],
  [{ frameId: 3, origin: B }, A, true, "different origin"],
  [{ frameId: 3, origin: "http://login.shop.test:47280" }, A, true, "different scheme and port"],
  [{ frameId: 3, origin: A }, null, true, "top origin unknown (null)"],
  [{ frameId: 3, origin: A }, undefined, true, "top origin unknown (undefined)"],
  [{ frameId: 3, origin: A }, "null", true, "top origin opaque"],
  [{ frameId: 3 }, A, true, "target origin missing"],
  [{ frameId: 3, origin: "null" }, A, true, "target origin opaque"],
  [{ frameId: 3 }, undefined, true, "both missing (equal, unknown)"],
  [{ frameId: 3, origin: null }, null, true, "both null (equal, unknown)"],
  [{ frameId: 3, origin: "null" }, "null", true, "both opaque (equal, unknown)"],
  [{ frameId: 3, origin: "chrome-extension://abc" }, "chrome-extension://abc", true, "equal non-http origins"],
  [{ frameId: 3, origin: "about:blank" }, "about:blank", true, "equal about: URLs"],
];

let failed = 0;
for (const [target, top, want, what] of rows) {
  const got = xo(target, top);
  const ok = got === want;
  if (!ok) failed++;
  console.log(`${ok ? "pass" : "FAIL"}  crossOriginTarget: ${what}: got ${got}, expected ${want}`);
}
console.log(failed ? `${failed} of ${rows.length} FAILED` : `all ${rows.length} passed`);
process.exit(failed ? 1 : 0);
