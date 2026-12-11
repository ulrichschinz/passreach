// Runs the ML-KEM-1024 known-answer tests, the cross-check and a speed measurement
// against the wasm32-unknown-unknown build under Node. No dependencies.
//
//   cargo build --release --target wasm32-unknown-unknown --lib
//   node wasm/run.mjs [kat] [cross] [bench]        (default: all three)
//
// The case logic mirrors tests/kat.rs; per-file case counts must match.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const wasmPath =
  process.env.F03A_WASM ?? join(root, "target/wasm32-unknown-unknown/release/f03a.wasm");
const module = new WebAssembly.Module(readFileSync(wasmPath));
const imports = WebAssembly.Module.imports(module);
if (imports.length !== 0) throw new Error(`unexpected imports: ${JSON.stringify(imports)}`);
const { exports: w } = new WebAssembly.Instance(module, {});

const IMPLS = [
  [0, "ml-kem"],
  [1, "libcrux-ml-kem"],
];
const EK = 1568, DK = 3168, CT = 1568, SS = 32;

const io = (len) => new Uint8Array(w.memory.buffer, w.io_ptr(), len);
const hex = (s) => Buffer.from(s, "hex");
const eq = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
function call(fn, id, ...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = io(total);
  let off = 0;
  for (const p of parts) { buf.set(p, off); off += p.length; }
  return fn(id, ...parts.map((p) => p.length));
}
const out = (...lens) => {
  const res = []; let off = 0;
  const buf = io(lens.reduce((a, b) => a + b, 0));
  for (const l of lens) { res.push(buf.slice(off, off + l)); off += l; }
  return res;
};

// Each op returns null on error status, mirroring Result<_, Error>.
const ops = (id) => ({
  keygen: (seed) => (call(w.kem_keygen, id, seed) === 0 ? out(EK, DK) : null),
  encaps: (ek, m) => (call(w.kem_encaps, id, ek, m) === 0 ? out(CT, SS) : null),
  decapsSeed: (seed, c) => (call(w.kem_decaps_seed, id, seed, c) === 0 ? out(SS)[0] : null),
  decapsExpanded: (dk, c) => (call(w.kem_decaps_expanded, id, dk, c) === 0 ? out(SS)[0] : null),
  checkEk: (ek) => call(w.kem_check_ek, id, ek) === 0,
  checkDk: (dk) => call(w.kem_check_dk, id, dk) === 0,
});

const load = (rel) => JSON.parse(readFileSync(join(root, "vectors", rel), "utf8"));
const groups = (f) => f.testGroups.filter((g) => g.parameterSet === "ML-KEM-1024");
const valid = (tc) => {
  if (tc.result === "valid") return true;
  if (tc.result === "invalid") return false;
  throw new Error(`unexpected result ${tc.result}`);
};

const suites = [
  ["ACVP keyGen", 25, "acvp/ML-KEM-keyGen-FIPS203.internalProjection.json", (o, g, tc) => {
    const r = o.keygen(Buffer.concat([hex(tc.d), hex(tc.z)]));
    return r !== null && eq(r[0], hex(tc.ek)) && eq(r[1], hex(tc.dk));
  }],
  ["ACVP encapDecap", 55, "acvp/ML-KEM-encapDecap-FIPS203.internalProjection.json", (o, g, tc) => {
    switch (g.function) {
      case "encapsulation": {
        const e = o.encaps(hex(tc.ek), hex(tc.m));
        const d = o.decapsExpanded(hex(tc.dk), hex(tc.c));
        return e !== null && eq(e[0], hex(tc.c)) && eq(e[1], hex(tc.k)) && d !== null && eq(d, hex(tc.k));
      }
      case "decapsulation": {
        const d = o.decapsExpanded(hex(tc.dk), hex(tc.c));
        return d !== null && eq(d, hex(tc.k));
      }
      case "decapsulationKeyCheck": return o.checkDk(hex(tc.dk)) === tc.testPassed;
      case "encapsulationKeyCheck": return o.checkEk(hex(tc.ek)) === tc.testPassed;
      default: throw new Error(`unknown ACVP function ${g.function}`);
    }
  }],
  ["Wycheproof mlkem_1024_test", 202, "wycheproof/mlkem_1024_test.json", (o, g, tc) => {
    const kg = o.keygen(hex(tc.seed));
    const ss = kg === null ? null : o.decapsSeed(hex(tc.seed), hex(tc.c));
    if (!valid(tc)) return kg === null || ss === null;
    return kg !== null && ss !== null && eq(kg[0], hex(tc.ek)) && eq(ss, hex(tc.K));
  }],
  ["Wycheproof mlkem_1024_encaps_test", 269, "wycheproof/mlkem_1024_encaps_test.json", (o, g, tc) => {
    const e = o.encaps(hex(tc.ek), hex(tc.m));
    if (!valid(tc)) return e === null;
    return e !== null && eq(e[0], hex(tc.c)) && eq(e[1], hex(tc.K));
  }],
  ["Wycheproof mlkem_1024_keygen_seed_test", 100, "wycheproof/mlkem_1024_keygen_seed_test.json", (o, g, tc) => {
    const r = o.keygen(hex(tc.seed));
    if (!valid(tc)) return r === null;
    return r !== null && eq(r[0], hex(tc.ek)) && eq(r[1], hex(tc.dk));
  }],
  ["Wycheproof mlkem_1024_semi_expanded_decaps_test", 9, "wycheproof/mlkem_1024_semi_expanded_decaps_test.json", (o, g, tc) => {
    const d = o.decapsExpanded(hex(tc.dk), hex(tc.c));
    if (!valid(tc)) return d === null;
    return d !== null && eq(d, hex(tc.K));
  }],
];

function kat() {
  let failedTotal = 0;
  for (const [id, name] of IMPLS) {
    const o = ops(id);
    let pass = 0, fail = 0;
    for (const [suite, expected, file, check] of suites) {
      let p = 0; const failed = [];
      for (const g of groups(load(file))) {
        for (const tc of g.tests) (check(o, g, tc) ? p++ : failed.push(tc.tcId));
      }
      console.log(`KAT wasm32 [${name}] ${suite}: ${p} passed, ${failed.length} failed ${JSON.stringify(failed)}`);
      if (p + failed.length !== expected) throw new Error(`${suite}: unexpected case count`);
      pass += p; fail += failed.length;
    }
    console.log(`KAT wasm32 [${name}] TOTAL: ${pass} passed, ${fail} failed`);
    failedTotal += fail;
  }
  return failedTotal;
}

function cross() {
  const n = 10000;
  const t0 = performance.now();
  const bad = w.kem_cross_check(n, 0xF03A_2026_1211_0001n);
  console.log(`cross-check wasm32 ml-kem vs libcrux-ml-kem: ${n} cases, ${bad} mismatches (${((performance.now() - t0) / 1000).toFixed(1)} s)`);
  return bad;
}

function bench() {
  const names = ["keygen (seed -> ek, dk)", "encaps (incl. ek check)", "decaps (prepared key)", "seed -> key -> decaps"];
  const iters = Number(process.env.F03A_BENCH_ITERS ?? 2000);
  console.log(`speed wasm32 (Node ${process.version}, ${process.arch}), ${iters} iterations, best of 5, microseconds per operation`);
  for (const [id, name] of IMPLS) {
    for (let op = 0; op < names.length; op++) {
      w.kem_bench(id, op, 200); // warm-up, lets the JIT tier up
      let best = Infinity;
      for (let r = 0; r < 5; r++) {
        const t0 = performance.now();
        w.kem_bench(id, op, iters);
        best = Math.min(best, performance.now() - t0);
      }
      // Each call has a fixed setup (one keygen + one encaps) of well under 1 % here.
      console.log(`speed wasm32 [${name}] ${names[op]}: ${((best * 1000) / iters).toFixed(1)}`);
    }
  }
}

const want = process.argv.slice(2);
const all = want.length === 0;
let failures = 0;
if (all || want.includes("kat")) failures += kat();
if (all || want.includes("cross")) failures += cross();
if (all || want.includes("bench")) bench();
process.exit(failures === 0 ? 0 : 1);
