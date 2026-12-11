// Node harness for spike F-03c.
//   node bench.mjs <module.wasm> [--selftest-only]
// Loads the raw wasm module (no wasm-bindgen), supplies entropy, runs the
// in-module known-answer tests if exported, then times the workloads.
import { readFile } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import { performance } from 'node:perf_hooks';

const [path, flag] = process.argv.slice(2);
const bytes = await readFile(path);
let memory;
const { instance } = await WebAssembly.instantiate(bytes, {
  env: {
    host_random(ptr, len) {
      webcrypto.getRandomValues(new Uint8Array(memory.buffer, ptr, len));
    },
  },
});
const x = instance.exports;
memory = x.memory;

console.log(`node ${process.version}, module ${path}, ${bytes.length} bytes`);
if (x.selftest) {
  const rc = x.selftest();
  console.log(`selftest: ${rc === 0 ? 'ok' : 'FAILED at check ' + rc}`);
  if (rc !== 0) process.exit(1);
} else {
  console.log('selftest: not built in (feature "selftest")');
}
if (flag === '--selftest-only') process.exit(0);

const jobs = [
  ['keygen (seed -> key pair -> pk bytes)', x.bench_keygen],
  ['public key parse + validate', x.bench_pk_parse],
  ['seal_to (64 B)', x.bench_seal],
  ['open_from (64 B)', x.bench_open],
  ['KEM encap', x.bench_encap],
  ['KEM decap', x.bench_decap],
];
const time = (f, n) => {
  const t = performance.now();
  if ((f(n) >>> 0) === 0xffffffff) throw new Error('workload failed');
  return (performance.now() - t) * 1000;
};
const [n1, n2] = [50, 550];
console.log('| operation | wasm µs/op (median of 7) |\n|---|---|');
for (const [name, f] of jobs) {
  time(f, n2); // warm-up, lets V8 tier up
  const runs = [];
  for (let i = 0; i < 7; i++) runs.push((time(f, n2) - time(f, n1)) / (n2 - n1));
  runs.sort((a, b) => a - b);
  console.log(`| ${name} | ${runs[3].toFixed(1)} |`);
}
