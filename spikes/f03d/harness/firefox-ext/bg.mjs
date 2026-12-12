// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Firefox MV3 background (event page; Firefox has no extension service
// worker). Runs the bench once at startup, in the background page and in a
// dedicated worker started from it, and posts the results to the local
// collector named in config.json (written by firefox-ext.mjs).
import { runBench } from './bench-core.mjs';

const url = (p) => browser.runtime.getURL(p);

async function inWorker(p) {
  return new Promise((resolve) => {
    const w = new Worker(url('worker.mjs'), { type: 'module' });
    w.onerror = (e) => resolve({ error: 'worker error: ' + (e.message || 'unknown') });
    w.onmessage = (ev) => {
      if (ev.data.done) { w.terminate(); resolve(ev.data.done); }
    };
    w.postMessage(p);
  });
}

(async () => {
  const cfg = await (await fetch(url('config.json'))).json();
  const post = (body) => fetch(cfg.collector, { method: 'POST', body: JSON.stringify(body) });
  try {
    const wasm = await (await fetch(url(cfg.wasm))).arrayBuffer();
    const expected = await (await fetch(url('expected-tags.json'))).json();
    const page = await runBench({ ...cfg, wasm, expected });
    const worker = await inWorker(cfg);
    await post({ env: navigator.userAgent, event_page: page, worker_from_event_page: worker });
  } catch (e) {
    await post({ error: String(e && e.stack ? e.stack : e) });
  }
})();
