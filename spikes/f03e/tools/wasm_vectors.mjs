// WASM vector harness: runs vectors.json against the wasm32-unknown-unknown build in Node.
//   cargo build --release --target wasm32-unknown-unknown --features wasm-abi
//   node tools/wasm_vectors.mjs [module.wasm] [vectors.json]
// Checks: every positive vector seals to its commit and ct and opens to its plaintext; every
// negative vector gives Decrypt; seal/open round trips over random inputs; a tampered ct
// (every byte position of every positive vector) gives Decrypt. Exit code 1 on any failure.
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const wasmPath = process.argv[2] ?? 'target/wasm32-unknown-unknown/release/f03e_aead_commit.wasm';
const vecPath = process.argv[3] ?? 'vectors.json';
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath), {});
const { memory, f03e_alloc, f03e_free, f03e_seal, f03e_open } = instance.exports;
if (!f03e_seal || !f03e_open) throw new Error('module lacks f03e_seal/f03e_open: build with --features wasm-abi');

const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const toHex = (u) => Buffer.from(u).toString('hex');
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// Every buffer is allocated, filled and freed per call; memory.buffer is re-read after each
// allocation because the module's memory may grow.
function withBufs(inputs, outLen, f) {
  const bufs = inputs.map((b) => {
    const p = f03e_alloc(b.length);
    new Uint8Array(memory.buffer, p, b.length).set(b);
    return [p, b.length];
  });
  const out = f03e_alloc(outLen);
  try {
    const r = f(bufs, out);
    return [r, new Uint8Array(memory.buffer, out, outLen).slice()];
  } finally {
    for (const [p, n] of bufs) f03e_free(p, n);
    f03e_free(out, outLen);
  }
}

function seal(key, nonce, aad, pt) {
  const [n, out] = withBufs([key, nonce, aad, pt], pt.length + 48, ([k, no, a, p], o) =>
    f03e_seal(k[0], no[0], a[0], a[1], p[0], p[1], o));
  if (n !== pt.length + 48) throw new Error(`seal wrote ${n} bytes`);
  return { commit: out.subarray(0, 32), ct: out.subarray(32) };
}

// Returns the plaintext, or null for Error::Decrypt.
function open(key, aad, commit, nonce, ct) {
  if (key.length !== 32) throw new Error('key must be 32 bytes');
  const [n, out] = withBufs([key, aad, commit, nonce, ct], ct.length, ([k, a, c, no, x], o) =>
    f03e_open(k[0], a[0], a[1], c[0], c[1], no[0], no[1], x[0], x[1], o));
  return n < 0 ? null : out.subarray(0, n);
}

let failures = 0;
const check = (ok, what) => {
  if (!ok) { failures++; console.log('FAIL', what); }
  return ok;
};

const doc = JSON.parse(readFileSync(vecPath, 'utf8'));
for (const v of doc.vectors) {
  const [key, aad, nonce, pt] = ['key', 'aad', 'nonce', 'plaintext'].map((k) => hex(v[k]));
  const s = seal(key, nonce, aad, pt);
  let ok = check(toHex(s.commit) === v.commit, `${v.name}: commit`);
  ok = check(toHex(s.ct) === v.ct, `${v.name}: ct`) && ok;
  const p = open(key, aad, hex(v.commit), nonce, hex(v.ct));
  ok = check(p !== null && eq(p, pt), `${v.name}: open`) && ok;
  // tampered ct: flip one bit in every byte position, one at a time
  const ct = hex(v.ct);
  let tamperOk = true;
  for (let i = 0; i < ct.length; i++) {
    ct[i] ^= 0x01;
    tamperOk = open(key, aad, hex(v.commit), nonce, ct) === null && tamperOk;
    ct[i] ^= 0x01;
  }
  ok = check(tamperOk, `${v.name}: tampered ct accepted`) && ok;
  if (ok) console.log('ok  ', v.name, `(+ ${ct.length} tampered ct rejected)`);
}

const negs = doc.negative ?? [];
check(negs.length >= 4, 'expected at least 4 negative vectors');
for (const v of negs) {
  const [key, aad, commit, nonce, ct] = ['key', 'aad', 'commit', 'nonce', 'ct'].map((k) => hex(v[k]));
  if (check(v.expect === 'Decrypt' && open(key, aad, commit, nonce, ct) === null, `${v.name}: not rejected`)) {
    console.log('ok  ', v.name, '(Decrypt)');
  }
}

// Round trips over random inputs, including the empty plaintext and block boundaries.
const rnd = (n) => new Uint8Array(randomBytes(n));
let trips = 0;
for (const len of [0, 1, 15, 16, 17, 63, 64, 65, 512, 4096, 70000]) {
  const key = rnd(32), nonce = rnd(24), aad = rnd(len % 200), pt = rnd(len);
  const s = seal(key, nonce, aad, pt);
  const p = open(key, aad, s.commit, nonce, s.ct);
  check(p !== null && eq(p, pt), `round trip len ${len}`);
  const t = s.ct.slice();
  t[t.length - 1] ^= 0x80;
  check(open(key, aad, s.commit, nonce, t) === null, `round trip len ${len}: tampered tag accepted`);
  trips++;
}
console.log(`ok   ${trips} random round trips (open returns the plaintext, tampered tag rejected)`);

console.log(`wasm32 in Node ${process.version}: ${doc.vectors.length} positive, ${negs.length} negative vectors, ` +
  `${failures === 0 ? 'all passed' : failures + ' FAILURES'}`);
process.exit(failures === 0 ? 0 : 1);
