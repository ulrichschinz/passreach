// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike: the cross-origin rule of R-B6 on its own, so that
// harness/unit.mjs can test every branch (critique round 4, n3: the
// fail-closed terms decide only when both origins are unknown in the same
// way, which no page can produce end to end). Loaded by background.js
// (Chromium: importScripts; Firefox: background.scripts).

"use strict";

/** An origin the rule can compare: http(s) only; "null", missing and other schemes are unknown. */
function knownOrigin(origin) {
  return typeof origin === "string" && /^https?:\/\/[^/]+$/.test(origin);
}

/**
 * R-B6 / 07 §4.2: a target in a non-top frame whose origin (the browser's
 * sender.origin, see validateFrame in background.js) differs from the top
 * frame's origin needs the confirmation naming its host. An unknown origin
 * on either side counts as cross-origin (fail closed), also when both are
 * unknown in the same way ("null" and "null"). An unknown top origin needs
 * no term of its own: a known target origin never equals it.
 */
function crossOriginTarget(target, topOrigin) {
  if (!target || target.frameId === 0) return false;
  if (!knownOrigin(target.origin)) return true;
  return target.origin !== topOrigin;
}

globalThis.F03H_crossOriginTarget = crossOriginTarget;
