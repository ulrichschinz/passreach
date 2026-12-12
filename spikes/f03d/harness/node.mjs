// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// WASM in Node: node harness/node.mjs <module.wasm> <expected-tags.json> [runs=7] [impl,impl...]
import { readFileSync } from 'node:fs';
import { loadavg } from 'node:os';
import { runBench } from './bench-core.mjs';

const [wasmPath, tagsPath, runs = '7', impls = 'rustcrypto_wipe'] = process.argv.slice(2);
if (!wasmPath || !tagsPath) throw new Error('usage: node.mjs <wasm> <expected-tags.json> [runs] [impls]');
const load_before = loadavg();
const res = await runBench({
  wasm: readFileSync(wasmPath),
  expected: JSON.parse(readFileSync(tagsPath, 'utf8')),
  runs: Number(runs),
  impls: impls.split(','),
  log: (m) => process.stderr.write(m + '\n'),
});
console.log(JSON.stringify({ env: `node ${process.version}`, wasm: wasmPath, load_before, load_after: loadavg(), ...res }));
