// Sanity check for the size-measurement modules: the optimised wasm really decodes and re-encodes.
// usage: node check-wasm.mjs   (after ./measure-wasm.sh)
import { readFileSync } from "node:fs";
const seeds = [["record", 0], ["commit", 1], ["heads", 2], ["body", 3]];
for (const v of ["own", "minicbor", "ciborium"]) {
  const results = [];
  for (const [seed, which] of seeds) {
    // fresh instance per call: the bump allocator never frees
    const { instance } = await WebAssembly.instantiate(readFileSync(`target/wasm-size/${v}.opt.wasm`));
    const { memory, buf, roundtrip } = instance.exports;
    const data = readFileSync(`fuzz/seeds/${seed}`);
    const p = buf(data.length);
    new Uint8Array(memory.buffer, p, data.length).set(data);
    const ok = roundtrip(which, p, data.length) >>> 0;
    // same bytes with one trailing byte must be rejected (high bit set)
    const q = buf(data.length + 1);
    const m = new Uint8Array(memory.buffer, q, data.length + 1);
    m.set(data);
    m[data.length] = 0;
    const bad = roundtrip(which, q, data.length + 1) >>> 0;
    if (ok & 0x80000000 || !(bad & 0x80000000)) throw new Error(`${v}/${seed}: ok=${ok.toString(16)} bad=${bad.toString(16)}`);
    results.push(ok.toString(16));
  }
  console.log(v, results.join(" "));
}
