// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Dedicated module worker: receives {wasm, runs, impls, ms}, fetches the
// module and the reference tags, runs the benchmark, posts the result.
import { runBench } from './bench-core.mjs';

self.onmessage = async (ev) => {
  const p = ev.data;
  try {
    const wasm = await (await fetch(p.wasm)).arrayBuffer();
    const expected = await (await fetch('expected-tags.json')).json();
    const res = await runBench({ ...p, wasm, expected, log: (m) => self.postMessage({ log: m }) });
    self.postMessage({ done: { env: navigator.userAgent, wasm: p.wasm, ...res } });
  } catch (e) {
    self.postMessage({ done: { error: String(e && e.stack ? e.stack : e) } });
  }
};
