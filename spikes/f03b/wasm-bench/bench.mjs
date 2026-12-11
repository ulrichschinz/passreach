// F-03b: run the composite signature in WebAssembly under Node.
//   node wasm-bench/bench.mjs <file.wasm> [runs=300] [msgBytes=1024] [out.json]
// 1. correctness: official RFC 10073 vectors, key_id known answer, a few negatives
// 2. timings: median / p95 over <runs> measured calls after a warm-up
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const [wasmPath, runsArg = '300', msgArg = '1024', outPath] = process.argv.slice(2);
const RUNS = Number(runsArg);
const MSG_LEN = Number(msgArg);

let mem;
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath), {
  env: {
    random_fill(ptr, len) {
      webcrypto.getRandomValues(new Uint8Array(mem.buffer, ptr, len));
      return 0;
    },
  },
});
const x = instance.exports;
mem = x.memory;

const u8 = () => new Uint8Array(mem.buffer);
function put(bytes) {
  const p = x.alloc(bytes.length);
  u8().set(bytes, p);
  return p;
}
const get = (p, n) => u8().slice(p, p + n);
const hex = (b) => Buffer.from(b).toString('hex');
const enc = (s) => new TextEncoder().encode(s);
function assert(c, what) {
  if (!c) throw new Error('FAILED: ' + what);
}

const SIG_MAX = 4731;
const PK_LEN = 2689;
const sigBuf = x.alloc(SIG_MAX);
const pkBuf = x.alloc(PK_LEN);

// --- thin wrappers ---------------------------------------------------------
function withBufs(arrs, f) {
  const ps = arrs.map(put);
  try {
    return f(...ps);
  } finally {
    ps.forEach((p, i) => x.dealloc(p, arrs[i].length));
  }
}
const vkNew = (pk) => withBufs([pk], (p) => x.vk_new(p, pk.length));
const verify = (vk, label, msg, sig) =>
  withBufs([label, msg, sig], (l, m, s) => x.vk_verify(vk, l, label.length, m, msg.length, s, sig.length));
const verifyRfc = (vk, m, ctx, sig, lowS) =>
  withBufs([m, ctx, sig], (a, b, c) => x.vk_verify_rfc(vk, a, m.length, b, ctx.length, c, sig.length, lowS ? 1 : 0));
const sign = (sk, label, msg) =>
  withBufs([label, msg], (l, m) => {
    const n = x.sk_sign(sk, l, label.length, m, msg.length, sigBuf);
    assert(n > 0, 'sign');
    return get(sigBuf, n);
  });
const signRfc = (sk, m, ctx) =>
  withBufs([m, ctx], (a, b) => {
    const n = x.sk_sign_rfc(sk, a, m.length, b, ctx.length, sigBuf);
    assert(n > 0, 'sign_rfc');
    return get(sigBuf, n);
  });
const pubOf = (sk) => {
  x.sk_public(sk, pkBuf);
  return get(pkBuf, PK_LEN);
};

// --- 1. correctness --------------------------------------------------------
const checks = [];
const ok = (name) => checks.push(name);

const tv = JSON.parse(readFileSync(join(here, '../vectors/rfc10073-testvectors.json'), 'utf8'));
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const t = tv.tests.find((e) => e.tcId === 'id-MLDSA87-ECDSA-P384-SHA512');
const M = b64(tv.m), CTX = b64(tv.ctx), EMPTY = new Uint8Array(0);
const tpk = b64(t.pk), ts = b64(t.s), tsc = b64(t.sWithContext), tsk = b64(t.sk);
{
  const vk = vkNew(tpk);
  assert(vk !== 0, 'official pk loads');
  assert(verifyRfc(vk, M, EMPTY, ts, false) === 1, 'official s verifies');
  ok('RFC 10073 vector: s verifies (empty ctx)');
  assert(verifyRfc(vk, M, CTX, tsc, false) === 1, 'official sWithContext verifies');
  ok('RFC 10073 vector: sWithContext verifies');
  assert(verifyRfc(vk, M, CTX, ts, false) === 0 && verifyRfc(vk, M, EMPTY, tsc, false) === 0, 'ctx is bound');
  ok('RFC 10073 vector: ctx swap rejected');

  const sk = withBufs([tsk], (p) => x.sk_from_rfc(p, tsk.length));
  assert(sk !== 0, 'official sk loads');
  assert(hex(pubOf(sk)) === hex(tpk), 'pk derived from official sk equals official pk');
  ok('RFC 10073 vector: keygen from sk reproduces pk');
  for (const c of [EMPTY, CTX]) {
    const s = signRfc(sk, M, c);
    assert(verifyRfc(vk, M, c, s, true) === 1, 'fresh signature verifies under official pk');
  }
  ok('RFC 10073 vector: fresh signatures from sk verify under pk');
  x.sk_free(sk);
  x.vk_free(vk);
}

// PassReach layer, fixed seeds 0x11*32 ‖ 0x22*48 (same as the native tests)
const seeds = new Uint8Array(80).fill(0x11, 0, 32).fill(0x22, 32);
const skFixed = withBufs([seeds], (p) => x.sk_new(p));
assert(skFixed !== 0, 'sk_new');
const pkFixed = pubOf(skFixed);
const vkFixed = vkNew(pkFixed);
{
  const idBuf = x.alloc(16);
  x.vk_key_id(vkFixed, idBuf);
  const id = hex(get(idBuf, 16));
  const expect = readFileSync(join(here, '../tests/kat_key_id.txt'), 'utf8').trim();
  assert(id === expect, `key_id ${id} == native ${expect}`);
  ok('key_id known answer equals native');

  const label = enc('vault-commit'), msg = enc('PassReach F-03b');
  const s = sign(skFixed, label, msg);
  assert(verify(vkFixed, label, msg, s) === 1, 'roundtrip');
  assert(verify(vkFixed, enc('vault-commiu'), msg, s) === 0, 'wrong label');
  assert(verify(vkFixed, label, enc('x'), s) === 0, 'wrong msg');
  for (const i of [0, 100, 4626, 4627, s.length - 1]) {
    const b = s.slice();
    b[i] ^= 1;
    assert(verify(vkFixed, label, msg, b) === 0, 'bit flip at ' + i);
  }
  assert(verify(vkFixed, label, msg, s.slice(0, s.length - 1)) === 0, 'truncated');
  const ext = new Uint8Array(s.length + 1);
  ext.set(s);
  assert(verify(vkFixed, label, msg, ext) === 0, 'extended');
  const swapped = new Uint8Array(s.length);
  swapped.set(s.slice(4627));
  swapped.set(s.slice(0, 4627), s.length - 4627);
  assert(verify(vkFixed, label, msg, swapped) === 0, 'swapped components');
  assert(verifyRfc(vkFixed, M, EMPTY, ts, false) === 0, 'mismatched key');
  const s2 = sign(skFixed, label, msg);
  assert(hex(s2.slice(0, 4627)) !== hex(s.slice(0, 4627)) && hex(s2.slice(4627)) !== hex(s.slice(4627)), 'hedged');
  ok('PassReach roundtrip, negatives, hedged signing');
  if (outPath) {
    writeFileSync(
      outPath.replace(/\.json$/, '.sig.json'),
      JSON.stringify({ pk: hex(pkFixed), label: 'vault-commit', msg: hex(msg), sig: hex(s) }),
    );
  }
}

// --- 2. timings ------------------------------------------------------------
function stats(a) {
  const s = [...a].sort((p, q) => p - q);
  const q = (f) => s[Math.min(s.length - 1, Math.ceil(f * s.length) - 1)];
  const r = (v) => Math.round(v * 1000) / 1000;
  return { median: r(q(0.5)), p95: r(q(0.95)), min: r(s[0]), max: r(s[s.length - 1]), mean: r(a.reduce((p, c) => p + c, 0) / a.length) };
}
function measure(f, runs = RUNS, warm = Math.max(20, Math.floor(RUNS / 10))) {
  for (let i = 0; i < warm; i++) f(i);
  const out = new Array(runs);
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    f(i);
    out[i] = performance.now() - t0;
  }
  return stats(out);
}

const label = enc('vault-commit');
const msg = webcrypto.getRandomValues(new Uint8Array(MSG_LEN));
const lp = put(label), mp = put(msg), seedP = put(seeds), pkP = put(pkFixed);

// pre-generate distinct signatures so verify does not always see the same input
const POOL = 32;
const sigs = [];
for (let i = 0; i < POOL; i++) sigs.push(sign(skFixed, label, msg));
const sigPs = sigs.map(put);
const sigLens = sigs.map((s) => s.length);

const timings = {};
timings.keygen_from_seeds = measure(() => {
  const k = x.sk_new(seedP);
  x.sk_free(k);
});
timings.sign_warm = measure(() => {
  if (x.sk_sign(skFixed, lp, label.length, mp, msg.length, sigBuf) === 0) throw new Error('sign');
});
timings.sign_cold_incl_keygen = measure(() => {
  const k = x.sk_new(seedP);
  if (x.sk_sign(k, lp, label.length, mp, msg.length, sigBuf) === 0) throw new Error('sign');
  x.sk_free(k);
});
timings.pk_decode = measure(() => {
  const k = x.vk_new(pkP, PK_LEN);
  x.vk_free(k);
});
timings.verify_warm = measure((i) => {
  const j = i % POOL;
  if (x.vk_verify(vkFixed, lp, label.length, mp, msg.length, sigPs[j], sigLens[j]) !== 1) throw new Error('verify');
});
timings.verify_cold_incl_pk_decode = measure((i) => {
  const j = i % POOL;
  const k = x.vk_new(pkP, PK_LEN);
  if (x.vk_verify(k, lp, label.length, mp, msg.length, sigPs[j], sigLens[j]) !== 1) throw new Error('verify');
  x.vk_free(k);
});

const lens = {};
for (const l of sigLens) lens[l] = (lens[l] || 0) + 1;

const result = {
  wasm: wasmPath,
  wasm_bytes: readFileSync(wasmPath).length,
  node: process.version,
  v8: process.versions.v8,
  arch: process.arch,
  runs: RUNS,
  msg_bytes: MSG_LEN,
  checks,
  sizes: { public_key: PK_LEN, private_seeds: 80, signature_lengths_seen: lens },
  timings_ms: timings,
};
if (outPath) writeFileSync(outPath, JSON.stringify(result, null, 1));
console.log(JSON.stringify(result, null, 1));
