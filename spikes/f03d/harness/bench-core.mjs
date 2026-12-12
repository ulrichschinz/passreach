// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03d: the measurement itself, shared by Node, dedicated workers and the
// MV3 service worker. No DOM, no Node APIs.
//
// For each m: `runs` times { new instance of the compiled module (fresh
// linear memory, as in a freshly started extension worker); time the first
// hash ("cold", includes growing the memory); time a second hash on the
// same instance ("warm") }. Before that, the RFC 9106 self-test runs inside
// the module. Tags are compared with the native reference.

const IMPL = { rustcrypto: 0, rustcrypto_wipe: 1, rust_argon2: 2 };
const enc = new TextEncoder();
const PASSWORD = enc.encode('correct horse battery staple');
const SALT = Uint8Array.from({ length: 32 }, (_, i) => i);

function hex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

function stats(a) {
  const s = [...a].sort((x, y) => x - y);
  const q = (r) => s[Math.min(s.length, Math.max(1, Math.ceil(r * s.length))) - 1];
  const r1 = (x) => Math.round(x * 10) / 10;
  return { median: r1(q(0.5)), p95: r1(q(0.95)), min: r1(s[0]), max: r1(s[s.length - 1]), runs: s.length };
}

/**
 * Overwrites the module's shadow stack with zeros. Call it from the host
 * while no WASM frame is active (between calls): then `__stack_pointer` is
 * back at its initial value and everything below it is dead stack. The
 * module is linked stack-first (wasm-ld default for Rust), so the stack is
 * [0, __stack_pointer) and static data starts at `__data_end` above it.
 * Exports come from build.rs. Throws if the layout is not as expected.
 */
export function clearStack(x) {
  const sp = x.__stack_pointer?.value, dataEnd = x.__data_end?.value;
  if (typeof sp !== 'number' || typeof dataEnd !== 'number' || dataEnd < sp) {
    throw new Error('clearStack: module does not export a stack-first layout');
  }
  new Uint8Array(x.memory.buffer, 0, sp).fill(0);
}

export function instance(module, password = PASSWORD) {
  const x = new WebAssembly.Instance(module, {}).exports;
  const put = (b) => {
    const p = x.buf_alloc(b.length);
    new Uint8Array(x.memory.buffer, p, b.length).set(b);
    return p;
  };
  const pw = put(password), salt = put(SALT), out = x.buf_alloc(32);
  const empty = x.buf_alloc(1);
  const bufs = x.buf_alloc(40);
  new Uint32Array(x.memory.buffer, bufs, 10).set([
    pw, password.length, salt, SALT.length, empty, 0, empty, 0, out, 32,
  ]);
  return {
    x,
    hash(impl, mMiB) {
      const rc = x.argon2_hash(impl, 2, mMiB * 1024, 3, 1, bufs);
      if (rc !== 0) throw new Error(`argon2_hash returned ${rc} (m=${mMiB} MiB)`);
      return hex(new Uint8Array(x.memory.buffer, out, 32));
    },
    /** What the host does after a derivation: stack, password and output buffers to zero. */
    release() {
      clearStack(x);
      new Uint8Array(x.memory.buffer, pw, password.length).fill(0);
      new Uint8Array(x.memory.buffer, out, 32).fill(0);
    },
  };
}

/**
 * @param {object} o
 * @param {ArrayBuffer|Uint8Array} o.wasm module bytes
 * @param {Record<string,string>} o.expected tags by m (MiB), from native
 * @param {string[]} [o.impls] keys of IMPL
 * @param {number[]} [o.ms] m values in MiB
 * @param {number} [o.runs]
 * @param {(msg:string)=>void} [o.log]
 */
export async function runBench(o) {
  const impls = o.impls ?? ['rustcrypto_wipe'];
  const ms = o.ms ?? [64, 128, 256];
  const runs = o.runs ?? 7;
  const log = o.log ?? (() => {});
  const module = await WebAssembly.compile(o.wasm);
  const res = { selftest: null, timings_ms: {}, tags: {}, tag_match: {}, memory_bytes: {}, errors: [] };

  {
    const { x } = instance(module);
    const got = x.rfc9106_selftest(), want = x.rfc9106_all_passed();
    res.selftest = { bits: got, all_passed_bits: want, passed: got === want };
  }

  for (const name of impls) {
    for (const m of ms) {
      const cold = [], warm = [];
      try {
        for (let i = 0; i < runs; i++) {
          let inst = instance(module);
          let t = performance.now();
          const tag1 = inst.hash(IMPL[name], m);
          cold.push(performance.now() - t);
          t = performance.now();
          const tag2 = inst.hash(IMPL[name], m);
          warm.push(performance.now() - t);
          inst.release();
          res.memory_bytes[m] = inst.x.memory.buffer.byteLength;
          const ok = tag1 === tag2 && tag1 === o.expected[String(m)];
          res.tags[`${name}/${m}`] = tag1;
          res.tag_match[`${name}/${m}`] = (res.tag_match[`${name}/${m}`] ?? true) && ok;
          inst = null;
          log(`${name} m=${m} run ${i + 1}/${runs}: cold ${cold.at(-1).toFixed(0)} ms, warm ${warm.at(-1).toFixed(0)} ms`);
        }
        res.timings_ms[`${name}/${m}/cold`] = stats(cold);
        res.timings_ms[`${name}/${m}/warm`] = stats(warm);
      } catch (e) {
        res.errors.push(`${name} m=${m}: ${e && e.message ? e.message : String(e)} after ${cold.length} runs`);
      }
    }
  }
  return res;
}
