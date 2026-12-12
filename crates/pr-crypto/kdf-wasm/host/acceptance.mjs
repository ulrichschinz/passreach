// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Acceptance test of the Argon2id module and its host (ADR 0304, ADR 0544),
// run against the real wasm-bindgen output:
//   node acceptance.mjs <pr_crypto_kdf_wasm_bg.wasm> <argon2id-kat.json>
//
// 1. layout: a fresh instance passes the stack-first check; a fake layout
//    with a buffer below the stack pointer is refused before any password
//    is written;
// 2. known answers: every vector of vectors/passreach/argon2id-kat.json
//    (256 MiB and 64 MiB), each in its own instance;
// 3. residue scan: two passwords one character apart, PIN parameters; the
//    whole linear memories are compared before the wipe (positive control:
//    they must differ) and after it (they must not differ in any byte);
// 4. errors: out-of-range parameters and an over-long password give typed
//    errors, and the caller's password buffer is wiped in every case.

import { readFileSync } from "node:fs";
import { KdfError, checkLayout, compileKdfModule, deriveOnce } from "./kdf-host.mjs";

const [wasmPath, katPath] = process.argv.slice(2);
if (!wasmPath || !katPath) {
    console.error("usage: node acceptance.mjs <kdf.wasm> <argon2id-kat.json>");
    process.exit(2);
}
const module = await compileKdfModule(readFileSync(wasmPath));
const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
let failures = 0;
const check = (ok, what) => {
    console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
    if (!ok) failures++;
};

// 1. Layout.
{
    const exports = new WebAssembly.Instance(module, {
        "./pr_crypto_kdf_wasm_bg.js": { __wbindgen_init_externref_table() {} },
    }).exports;
    const l = checkLayout(exports);
    check(true, `stack-first layout: stack [0, ${l.stackTop}), password at ${l.password}, salt at ${l.salt}, output at ${l.output}`);
    const fake = {
        ...exports,
        __stack_pointer: new WebAssembly.Global({ value: "i32", mutable: true }, l.password + 64),
    };
    let refused = false;
    try {
        checkLayout(fake);
    } catch (e) {
        refused = e instanceof KdfError && e.code === "layout";
    }
    check(refused, "a buffer below the stack pointer is refused (code layout)");
}

// 2. Known answers.
const kat = JSON.parse(readFileSync(katPath, "utf8"));
for (const v of kat.vectors) {
    const pw = hex(v.password);
    const t0 = performance.now();
    const out = deriveOnce(module, pw, hex(v.salt), { mKib: v.m_kib, t: v.t });
    const ms = (performance.now() - t0).toFixed(0);
    check(toHex(out) === v.out && pw.every((b) => b === 0), `KAT ${v.name} (${v.m_kib} KiB, ${ms} ms incl. instantiation and wipe)`);
}

// 3. Residue scan.
{
    const enc = new TextEncoder();
    const salt = new Uint8Array(32).fill(7);
    const snaps = {};
    for (const pw of ["correct horse battery staple", "correct horse battery stapla"]) {
        deriveOnce(module, enc.encode(pw), salt, { mKib: 65_536, t: 3 }, (mem, phase) => {
            (snaps[phase] ??= []).push(mem.slice());
        });
    }
    const differing = ([a, b]) => {
        let n = 0;
        const len = Math.max(a.length, b.length);
        for (let i = 0; i < len; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) n++;
        return n;
    };
    const before = differing(snaps["before-wipe"]);
    const after = differing(snaps["after-wipe"]);
    const nonzero = snaps["after-wipe"].reduce((n, m) => n + m.reduce((k, x) => k + (x !== 0), 0), 0);
    check(before > 0, `positive control: ${before} bytes differ between the two memories before the wipe`);
    check(after === 0 && nonzero === 0, `after the wipe: ${after} differing bytes, ${nonzero} non-zero bytes in ${snaps["after-wipe"][0].length} bytes of memory`);
}

// 4. Errors.
for (const [what, pw, params, code] of [
    ["m below 64 MiB", new Uint8Array([1, 2, 3]), { mKib: 1024, t: 3 }, "kdf-params"],
    ["t below 3", new Uint8Array([1, 2, 3]), { mKib: 65_536, t: 2 }, "kdf-params"],
    ["password above 4096 bytes", new Uint8Array(4097).fill(1), { mKib: 65_536, t: 3 }, "invalid-input"],
]) {
    let got = null;
    try {
        deriveOnce(module, pw, new Uint8Array(32), params);
    } catch (e) {
        got = e instanceof KdfError ? e.code : String(e);
    }
    check(got === code && pw.every((b) => b === 0), `${what}: error ${got}, password buffer wiped`);
}

console.log(failures === 0 ? "kdf-wasm acceptance: all checks passed" : `kdf-wasm acceptance: ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
