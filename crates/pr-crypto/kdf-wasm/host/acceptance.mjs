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
// 3. residue scan: two passwords one character apart, PIN parameters:
//    a. before the host's wipe the two memories differ (positive control of
//       the scan) but neither contains its password: the module itself
//       wiped the password buffer and left no copy of it;
//    b. the memory did not grow after the password was written
//       (kdf_prepare grew it first; the host refuses otherwise), and with
//       kdf_prepare disabled the host does refuse (negative control);
//    c. after the wipe nothing is left, and the host keeps no reference: a
//       WeakRef to the memory's buffer is cleared by a garbage collection
//       (needs node --expose-gc);
// 4. errors: out-of-range parameters and an over-long password give typed
//    errors, a failed instantiation and a module without memory give their
//    own error (not a masking TypeError from the wipe), and the caller's
//    password buffer is wiped in every case.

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
    const passwords = ["correct horse battery staple", "correct horse battery stapla"];
    const refs = [];
    for (const pw of passwords) {
        deriveOnce(module, enc.encode(pw), salt, { mKib: 65_536, t: 3 }, (mem, phase) => {
            (snaps[phase] ??= []).push(mem.slice());
            if (phase === "after-wipe") refs.push(new WeakRef(mem.buffer));
        });
    }
    const occurrences = (mem, needle) => {
        let n = 0;
        outer: for (let i = 0; i + needle.length <= mem.length; i++) {
            for (let j = 0; j < needle.length; j++) if (mem[i + j] !== needle[j]) continue outer;
            n++;
        }
        return n;
    };
    // Needle: the shared 27-byte prefix would match either password; use each in full.
    const found = passwords.map((pw, k) => occurrences(snaps["before-wipe"][k], enc.encode(pw)));
    check(found.every((n) => n === 0), `before the host's wipe, neither password is in the module's memory (occurrences ${found.join(", ")})`);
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
    if (typeof globalThis.gc !== "function") {
        check(false, "garbage collection check needs node --expose-gc");
    } else {
        // WeakRefs are cleared only after the current job: yield, collect, yield.
        await new Promise((r) => setTimeout(r, 0));
        globalThis.gc();
        await new Promise((r) => setTimeout(r, 0));
        globalThis.gc();
        const alive = refs.filter((r) => r.deref() !== undefined).length;
        check(refs.length === 2 && alive === 0, `the host keeps no reference: ${alive} of ${refs.length} instance memories alive after gc`);
        // Control of the method: a memory someone still holds survives the gc.
        let held = null;
        let heldRef = null;
        deriveOnce(module, enc.encode("held"), salt, { mKib: 65_536, t: 3 }, (mem, phase) => {
            if (phase === "after-wipe") {
                held = mem.buffer;
                heldRef = new WeakRef(mem.buffer);
            }
        });
        await new Promise((r) => setTimeout(r, 0));
        globalThis.gc();
        await new Promise((r) => setTimeout(r, 0));
        globalThis.gc();
        check(heldRef?.deref() === held && held !== null, "control: a memory that is still referenced survives the gc");
        held = null;
    }
}

// 3b. Negative control of the growth check: without kdf_prepare the Argon2
//     blocks are allocated after the password was written, and the host
//     must refuse the result.
{
    const pw = new TextEncoder().encode("grow");
    let got = null;
    try {
        deriveOnce(module, pw, new Uint8Array(32), { mKib: 65_536, t: 3 }, undefined, (e) => ({ ...e, kdf_prepare: () => 0 }));
    } catch (e) {
        got = e instanceof KdfError ? `${e.code}: ${e.message}` : String(e);
    }
    check(got?.startsWith("layout: KDF module refused: memory grew") && pw.every((b) => b === 0), `without kdf_prepare the host refuses: ${got}`);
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
// A module that cannot be instantiated (an unresolved import) and one without
// memory: the original error surfaces and the password is wiped.
{
    const header = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    const needsImport = new Uint8Array([...header, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x02, 0x07, 0x01, 0x01, 0x78, 0x01, 0x79, 0x00, 0x00]);
    for (const [what, bytes, ok] of [
        ["instantiation fails", needsImport, (e) => !(e instanceof KdfError) && !/reading 'exports'|reading 'memory'|buffer/.test(String(e))],
        ["module without memory", new Uint8Array(header), (e) => e instanceof KdfError && e.code === "layout" && /no exported memory/.test(e.message)],
    ]) {
        const m = await compileKdfModule(bytes);
        const pw = new Uint8Array([9, 9, 9]);
        let err = null;
        try {
            deriveOnce(m, pw, new Uint8Array(32), { mKib: 65_536, t: 3 });
        } catch (e) {
            err = e;
        }
        check(err !== null && ok(err) && pw.every((b) => b === 0), `${what}: ${String(err)}, password buffer wiped`);
    }
}

console.log(failures === 0 ? "kdf-wasm acceptance: all checks passed" : `kdf-wasm acceptance: ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
