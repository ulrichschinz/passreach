// WASM throughput in Node: node bench/wasm_bench.mjs <path-to-f03e_aead_commit.wasm>
// The module is a plain wasm32-unknown-unknown cdylib with C-ABI exports (no wasm-bindgen needed).
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';

const path = process.argv[2] ?? 'target/wasm32-unknown-unknown/release/f03e_aead_commit.wasm';
const { instance } = await WebAssembly.instantiate(readFileSync(path), {});
const { f03e_seal_loop, f03e_open_loop, f03e_reject_loop } = instance.exports;

function measure(f, len, iters) {
  f(len, Math.floor(iters / 10) + 1); // warm-up (tier-up to TurboFan)
  let best = Infinity;
  for (let i = 0; i < 5; i++) {
    const t = performance.now();
    f(len, iters);
    best = Math.min(best, (performance.now() - t) / 1000);
  }
  return best / iters;
}

console.log(`wasm32 in Node ${process.version} (${process.arch} ${process.platform}), module ${path}`);
console.log('     size   seal us/op seal MiB/s   open us/op open MiB/s reject us/op');
for (const [len, iters] of [[512, 100000], [16 * 1024, 10000], [4 * 1024 * 1024, 40]]) {
  const s = measure(f03e_seal_loop, len, iters);
  const o = measure(f03e_open_loop, len, iters);
  const r = measure(f03e_reject_loop, len, Math.max(iters, 20000) * 10); // amortises the one setup seal
  const mib = len / (1024 * 1024);
  const f = (x, w, d) => x.toFixed(d).padStart(w);
  console.log(`${String(len).padStart(9)} ${f(s * 1e6, 12, 3)} ${f(mib / s, 10, 1)} ${f(o * 1e6, 12, 3)} ${f(mib / o, 10, 1)} ${f(r * 1e6, 12, 3)}`);
}
