// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike popup. TEST ONLY. Shows which tab, frame and origin asked for
// the popup (as recorded by the background from the browser-supplied sender)
// and reports its own opening to the measurement control server.

"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const CONTROL = "http://127.0.0.1:47990";

function render(rows) {
  const dl = document.getElementById("info");
  dl.replaceChildren();
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v == null ? "-" : String(v);
    dl.append(dt, dd);
  }
}

api.runtime.sendMessage({ type: "popup-hello" }).then((resp) => {
  const o = resp?.opener ?? null;
  render([
    ["opened via", o ? o.via : "toolbar or shortcut (no pending request)"],
    ["origin", o?.origin],
    ["frame id", o?.frameId],
    ["tab id", o?.tabId],
    ["url", o?.url],
  ]);
  fetch(`${CONTROL}/log`, {
    method: "POST",
    body: JSON.stringify({
      ev: "popup-opened",
      browser: resp?.browser,
      t: Date.now(),
      opener: o,
      size: [innerWidth, innerHeight],
      visibility: document.visibilityState,
    }),
  })
    .catch(() => {})
    .finally(() => {
      if (resp?.autoCloseMs > 0) setTimeout(() => window.close(), resp.autoCloseMs);
    });
});
