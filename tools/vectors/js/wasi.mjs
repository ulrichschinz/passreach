// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Minimal WASI preview 1 host for the pr-vectors runner (ADR 0010).
//
// The same file runs in Node and in browsers, so the Node and browser runs
// execute the same host code. It offers exactly what the runner needs:
// arguments, standard input from a byte array, standard output and error
// into strings, and the exit status. There is no file system, no clock and
// no environment: every other WASI call answers ENOSYS (or EBADF for file
// descriptors), so a runner that tried to read files directly would fail
// visibly instead of reading something unexpected.

const ESUCCESS = 0;
const EBADF = 8;
const ENOSYS = 52;

class Exit {
  constructor(code) {
    this.code = code;
  }
}

/**
 * Runs a WASI command module once.
 * @param {BufferSource | WebAssembly.Module} wasm module bytes or a compiled module
 * @param {{args: string[], stdin?: Uint8Array}} options args[0] is the program name
 * @returns {Promise<{code: number | null, trap: string | null, stdout: string, stderr: string, ms: number}>}
 *   code is null if the module trapped (a Rust panic aborts with a trap).
 */
export async function runWasi(wasm, { args, stdin = new Uint8Array(0) }) {
  const module = wasm instanceof WebAssembly.Module ? wasm : await WebAssembly.compile(wasm);
  const enc = new TextEncoder();
  const argBytes = args.map((a) => enc.encode(`${a}\0`));
  const out = { 1: [], 2: [] };
  let inPos = 0;
  let memory;
  const view = () => new DataView(memory.buffer);
  const bytes = () => new Uint8Array(memory.buffer);

  const wasi = {
    args_sizes_get(argcPtr, sizePtr) {
      view().setUint32(argcPtr, argBytes.length, true);
      view().setUint32(sizePtr, argBytes.reduce((n, a) => n + a.length, 0), true);
      return ESUCCESS;
    },
    args_get(argvPtr, bufPtr) {
      let p = bufPtr;
      argBytes.forEach((a, i) => {
        view().setUint32(argvPtr + 4 * i, p, true);
        bytes().set(a, p);
        p += a.length;
      });
      return ESUCCESS;
    },
    environ_sizes_get(countPtr, sizePtr) {
      view().setUint32(countPtr, 0, true);
      view().setUint32(sizePtr, 0, true);
      return ESUCCESS;
    },
    environ_get() {
      return ESUCCESS;
    },
    fd_read(fd, iovs, iovsLen, nreadPtr) {
      if (fd !== 0) return EBADF;
      let n = 0;
      for (let i = 0; i < iovsLen; i++) {
        const buf = view().getUint32(iovs + 8 * i, true);
        const len = view().getUint32(iovs + 8 * i + 4, true);
        const chunk = stdin.subarray(inPos, inPos + len);
        bytes().set(chunk, buf);
        inPos += chunk.length;
        n += chunk.length;
        if (chunk.length < len) break;
      }
      view().setUint32(nreadPtr, n, true);
      return ESUCCESS;
    },
    fd_write(fd, iovs, iovsLen, nwrittenPtr) {
      if (fd !== 1 && fd !== 2) return EBADF;
      let n = 0;
      for (let i = 0; i < iovsLen; i++) {
        const buf = view().getUint32(iovs + 8 * i, true);
        const len = view().getUint32(iovs + 8 * i + 4, true);
        out[fd].push(bytes().slice(buf, buf + len));
        n += len;
      }
      view().setUint32(nwrittenPtr, n, true);
      return ESUCCESS;
    },
    proc_exit(code) {
      throw new Exit(code);
    },
    // No pre-opened directories: the runner gets its files on stdin.
    fd_prestat_get() {
      return EBADF;
    },
    fd_prestat_dir_name() {
      return EBADF;
    },
    fd_close() {
      return EBADF;
    },
  };
  const imports = { wasi_snapshot_preview1: {} };
  for (const imp of WebAssembly.Module.imports(module)) {
    if (imp.module !== "wasi_snapshot_preview1" || imp.kind !== "function") {
      throw new Error(`unexpected import ${imp.module}.${imp.name}`);
    }
    imports.wasi_snapshot_preview1[imp.name] = wasi[imp.name] ?? (() => ENOSYS);
  }

  const instance = await WebAssembly.instantiate(module, imports);
  memory = instance.exports.memory;
  let code = 0;
  let trap = null;
  const t0 = performance.now();
  try {
    instance.exports._start();
  } catch (e) {
    if (e instanceof Exit) code = e.code;
    else {
      code = null;
      trap = String(e);
    }
  }
  const ms = performance.now() - t0;
  const dec = (chunks) => {
    const all = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let p = 0;
    for (const c of chunks) {
      all.set(c, p);
      p += c.length;
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(all);
  };
  return { code, trap, stdout: dec(out[1]), stderr: dec(out[2]), ms };
}
