// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Types of kdf-host.mjs for TypeScript callers (the extension, ADR 0696).

export declare const STATUS: Readonly<{ OK: 0; INVALID_INPUT: 1; KDF_PARAMS: 2; OUT_OF_MEMORY: 3; ERROR: 4 }>;

export declare class KdfError extends Error {
  constructor(code: string, message: string);
  /** "invalid-input" | "kdf-params" | "out-of-memory" | "layout" | "error" */
  code: string;
}

export declare function compileKdfModule(bytes: BufferSource): Promise<WebAssembly.Module>;

export declare function checkLayout(exports: WebAssembly.Exports): {
  stackTop: number;
  password: number;
  capacity: number;
  salt: number;
  output: number;
};

export declare function deriveOnce(
  module: WebAssembly.Module,
  password: Uint8Array,
  salt: Uint8Array,
  params: { mKib: number; t: number },
  inspect?: (memory: Uint8Array, phase: string) => void,
  wrapExports?: (exports: WebAssembly.Exports) => WebAssembly.Exports,
): Uint8Array;
