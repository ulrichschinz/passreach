// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Host side of the Argon2id module (ADR 0304 items 1-3, ADR 0544).
//
// One derivation = one fresh WebAssembly.Instance of the KDF module
// (crates/pr-crypto/kdf-wasm, after wasm-bindgen --target web), driven
// directly through its integer exports, never through the long-lived core
// instance. Before running the KDF the host checks the memory layout:
// the module must be linked stack-first, i.e. every buffer lies above the
// initial __stack_pointer, so that the shadow stack is the range
// [0, __stack_pointer) and nothing else. After the call the host copies
// the 32-byte output and overwrites the instance's whole linear memory
// (shadow stack, password, salt and output buffers, Argon2 blocks, heap)
// with zeros before it drops every reference to the instance.
//
// What this cannot clear (ADR 0304 item 5): copies of the password in
// JavaScript strings or buffers outside the instance (the caller wipes the
// Uint8Array it passes in; strings cannot be wiped), and, until garbage
// collection, the zeroed 257 MiB memory object itself.
//
// Works in browsers (service worker, dedicated worker) and in Node.

/** Status values of kdf_derive (crates/pr-crypto/kdf-wasm/src/lib.rs). */
export const STATUS = Object.freeze({ OK: 0, INVALID_INPUT: 1, KDF_PARAMS: 2, OUT_OF_MEMORY: 3, ERROR: 4 });

/** Error of a derivation; `code` is one of "invalid-input", "kdf-params",
 * "out-of-memory", "layout", "error". "out-of-memory" is never reported as
 * a wrong password (ADR 0304). */
export class KdfError extends Error {
    constructor(code, message) {
        super(message);
        this.name = "KdfError";
        this.code = code;
    }
}

const CODES = { 1: "invalid-input", 2: "kdf-params", 3: "out-of-memory", 4: "error" };

/** Compiles the KDF module once; instances are created per derivation. */
export async function compileKdfModule(bytes) {
    return WebAssembly.compile(bytes);
}

function imports(state) {
    return {
        "./pr_crypto_kdf_wasm_bg.js": {
            // Same as wasm-bindgen's glue; the module uses no externrefs.
            __wbindgen_init_externref_table() {
                const table = state.exports.__wbindgen_externrefs;
                table.set(0, undefined);
                table.set(1024, undefined);
                table.set(1025, null);
                table.set(1026, true);
                table.set(1027, false);
            },
        },
    };
}

/**
 * Checks the layout of a fresh instance: exported memory and
 * __stack_pointer, a non-empty stack, and every I/O buffer above the
 * initial stack pointer (stack-first). Returns the addresses.
 * Throws KdfError("layout") otherwise; then no password is written.
 */
export function checkLayout(exports) {
    const fail = (why) => {
        throw new KdfError("layout", `KDF module refused: ${why}`);
    };
    if (!(exports.memory instanceof WebAssembly.Memory)) fail("no exported memory");
    if (!(exports.__stack_pointer instanceof WebAssembly.Global)) fail("__stack_pointer is not exported");
    for (const f of ["kdf_password_ptr", "kdf_password_capacity", "kdf_salt_ptr", "kdf_output_ptr", "kdf_derive"]) {
        if (typeof exports[f] !== "function") fail(`${f} is not exported`);
    }
    const sp = Number(exports.__stack_pointer.value);
    const size = exports.memory.buffer.byteLength;
    const layout = {
        stackTop: sp,
        password: exports.kdf_password_ptr(),
        capacity: exports.kdf_password_capacity(),
        salt: exports.kdf_salt_ptr(),
        output: exports.kdf_output_ptr(),
    };
    if (!(sp > 0 && sp < size)) fail(`stack pointer ${sp} outside the memory`);
    for (const [name, at, len] of [
        ["password", layout.password, layout.capacity],
        ["salt", layout.salt, 32],
        ["output", layout.output, 32],
    ]) {
        if (!(at >= sp && at + len <= size)) {
            fail(`${name} buffer at ${at} is not above the stack (stack-first layout required)`);
        }
    }
    return layout;
}

/**
 * Runs one Argon2id derivation (v1.3, p = 1, 32-byte output) in a new
 * instance of `module` and destroys the instance's memory afterwards.
 *
 * @param {WebAssembly.Module} module from compileKdfModule
 * @param {Uint8Array} password UTF-8(NFKC(password)); wiped by this function
 * @param {Uint8Array} salt 32 bytes
 * @param {{mKib: number, t: number}} params
 * @param {(memory: Uint8Array, phase: string) => void} [inspect] test hook,
 *        called with the live memory "before-wipe" and "after-wipe"
 * @returns {Uint8Array} the 32-byte output; the caller wipes it after use
 */
export function deriveOnce(module, password, salt, { mKib, t }, inspect) {
    if (!(password instanceof Uint8Array) || !(salt instanceof Uint8Array) || salt.length !== 32) {
        password?.fill?.(0);
        throw new KdfError("invalid-input", "password must be a Uint8Array and salt 32 bytes");
    }
    const state = {};
    let instance = new WebAssembly.Instance(module, imports(state));
    state.exports = instance.exports;
    let memory = null;
    try {
        instance.exports.__wbindgen_start?.();
        const layout = checkLayout(instance.exports);
        if (password.length > layout.capacity) {
            throw new KdfError("invalid-input", "password too long");
        }
        memory = new Uint8Array(instance.exports.memory.buffer);
        memory.set(password, layout.password);
        memory.set(salt, layout.salt);
        password.fill(0);
        const status = instance.exports.kdf_derive(password.length, mKib, t);
        // The memory may have grown during the call: take a fresh view.
        memory = new Uint8Array(instance.exports.memory.buffer);
        if (status !== STATUS.OK) {
            throw new KdfError(CODES[status] ?? "error", `kdf_derive failed with status ${status}`);
        }
        return memory.slice(layout.output, layout.output + 32);
    } finally {
        password.fill(0);
        memory = new Uint8Array(instance.exports.memory.buffer);
        inspect?.(memory, "before-wipe");
        // Shadow stack [0, __stack_pointer), the I/O buffers, the Argon2
        // blocks and the heap: everything.
        memory.fill(0);
        inspect?.(memory, "after-wipe");
        memory = null;
        state.exports = null;
        instance = null;
    }
}
