// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Tells the background that the user is there (ADR 0712): only for keys,
// clicks and scrolling the browser itself reports (`isTrusted`), never for
// what a page does on its own, such as fetching the next one-time code.

import { request } from "../shared/channel";
import { ACTIVITY_MS } from "../shared/limits";
import { webext } from "../shared/webext";

export function reportActivity(target: EventTarget = window): void {
  if (webext() === undefined) return;
  let last = -Infinity;
  const seen = (e: Event) => {
    if (!e.isTrusted || performance.now() - last < ACTIVITY_MS) return;
    last = performance.now();
    request("activity", {}).catch(() => undefined);
  };
  for (const type of ["keydown", "pointerdown", "wheel"]) target.addEventListener(type, seen, { capture: true, passive: true });
}
