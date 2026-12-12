// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// MV3 service worker of the bench extension. browser.mjs copies
// bench-core.mjs, the .wasm files and expected-tags.json next to it and
// calls self.f03d(params) through Playwright.
import { runBench } from './bench-core.mjs';

self.f03d = async (p) => {
  try {
    const wasm = await (await fetch(chrome.runtime.getURL(p.wasm))).arrayBuffer();
    const expected = await (await fetch(chrome.runtime.getURL('expected-tags.json'))).json();
    const res = await runBench({ ...p, wasm, expected });
    return { env: navigator.userAgent + ' (MV3 service worker)', wasm: p.wasm, ...res };
  } catch (e) {
    return { error: String(e && e.stack ? e.stack : e) };
  }
};
