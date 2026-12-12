// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Password-dependent residue in WASM linear memory after a derivation.
//   node harness/residue-scan.mjs <module.wasm> [m_mib=64]
//
// Same method as the critique's scan3.mjs, extended to the whole memory:
// two fresh instances hash two passwords that differ in one character (same
// length, so the allocator does the same work), then the two linear memories
// are compared byte by byte. Reported per implementation, once directly
// after argon2_hash returns ("raw") and once after the host's release()
// (shadow stack cleared, password and output buffers zeroed).
// Also reported: the 8 KiB window 0xfe000-0x100000 that scan3.mjs looks at.
import { readFileSync } from 'node:fs';
import { instance } from './bench-core.mjs';

const [wasmPath, mMiB = '64'] = process.argv.slice(2);
const module = await WebAssembly.compile(readFileSync(wasmPath));
const enc = new TextEncoder();
const PW_A = enc.encode('correct horse battery staple');
const PW_B = enc.encode('correct horse battery stapla');

function snapshot(impl, pw, release) {
  const inst = instance(module, pw);
  inst.hash(impl, Number(mMiB));
  if (release) inst.release();
  return new Uint8Array(inst.x.memory.buffer).slice();
}

function compare(a, b, from = 0, to = Math.min(a.length, b.length)) {
  let diff = 0, longest = 0, cur = 0;
  const regions = [];
  let start = -1;
  for (let i = from; i < to; i++) {
    const d = a[i] !== b[i];
    if (d) { diff++; cur++; if (start < 0) start = i; } else { if (start >= 0) regions.push([start, i - start]); start = -1; cur = 0; }
    longest = Math.max(longest, cur);
  }
  if (start >= 0) regions.push([start, to - start]);
  return { differing_bytes: diff, longest_run: longest, regions: regions.slice(0, 12).map(([s, l]) => `0x${s.toString(16)}+${l}`) };
}

const out = { wasm: wasmPath, m_mib: Number(mMiB), passwords: 'one character apart, same length', results: {} };
for (const [name, impl] of [['rustcrypto_wipe', 1], ['rustcrypto', 0], ['rust_argon2', 2]]) {
  for (const release of [false, true]) {
    const a = snapshot(impl, PW_A, release), b = snapshot(impl, PW_B, release);
    out.results[`${name}/${release ? 'after release()' : 'raw'}`] = {
      memory_bytes: [a.length, b.length],
      whole_memory: compare(a, b),
      stack_window_0xfe000_0x100000: compare(a, b, 0xfe000, 0x100000),
    };
  }
}
console.log(JSON.stringify(out, null, 1));
