// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The master-password KDF outside the client core (ADR 0304, 0544, 0696).
//
// Argon2id runs in pr-crypto-kdf-wasm, never in the long-lived pr-wasm
// core instance: every derivation gets a fresh WebAssembly.Instance whose
// whole memory is zeroed and dropped afterwards (kdf-host.mjs).
//   - Chromium: the background is a service worker, which cannot start
//     workers; the fresh instance runs in the service worker itself.
//   - Firefox: the background is an event page; the fresh instance runs in
//     a dedicated worker that is terminated after the one derivation.
// pr-wasm reaches this through the `kdf` callback of its slot object.

import { compileKdfModule, deriveOnce } from "../../../../crates/pr-crypto/kdf-wasm/host/kdf-host.mjs";
import kdfWasmUrl from "../../../../target/wasm-pkg-fake/kdf/pr_crypto_kdf_wasm_bg.wasm?url";

let compiled: Promise<WebAssembly.Module> | null = null;

/** The compiled KDF module (compiling holds no secret; instances are per derivation). */
function kdfModule(): Promise<WebAssembly.Module> {
  compiled ??= (async () => {
    const r = await fetch(kdfWasmUrl);
    if (!r.ok) throw new Error(`KDF module not loadable (HTTP ${String(r.status)})`);
    return await compileKdfModule(await r.arrayBuffer());
  })();
  // A failed load is retried on the next derivation.
  compiled.catch(() => {
    compiled = null;
  });
  return compiled;
}

/** One derivation in a fresh instance in this context; wipes `password`. */
export async function deriveHere(password: Uint8Array, salt: Uint8Array, mKib: number, t: number): Promise<Uint8Array> {
  try {
    const m = await kdfModule();
    return deriveOnce(m, password, salt, { mKib, t });
  } finally {
    password.fill(0);
  }
}

interface KdfReply {
  ok: boolean;
  out?: Uint8Array;
  error?: string;
}

/** One derivation in a dedicated worker that is terminated afterwards (Firefox event page). */
function deriveInWorker(password: Uint8Array, salt: Uint8Array, mKib: number, t: number): Promise<Uint8Array> {
  const worker = new Worker(new URL("./kdf-worker.ts", import.meta.url), { type: "module" });
  return new Promise<Uint8Array>((resolveP, rejectP) => {
    worker.onmessage = (e: MessageEvent<KdfReply>) => {
      worker.terminate();
      const d = e.data;
      if (d.ok && d.out instanceof Uint8Array && d.out.length === 32) resolveP(d.out);
      else rejectP(new Error(`password KDF failed: ${d.error ?? "bad reply"}`));
    };
    worker.onerror = () => {
      worker.terminate();
      rejectP(new Error("password KDF worker failed"));
    };
    // The password moves into the worker (transferred, not copied).
    worker.postMessage({ password, salt, mKib, t }, [password.buffer]);
  });
}

/**
 * The `kdf` callback for pr-wasm: Argon2id(password, salt, mKib, t, p = 1),
 * 32 bytes. `password` is pr-wasm's copy; it is wiped here (its bytes move
 * into a private buffer first, so the caller's array stays usable).
 */
export async function passwordKdf(password: Uint8Array, salt: Uint8Array, mKib: number, t: number): Promise<Uint8Array> {
  const own = new Uint8Array(password);
  password.fill(0);
  if (typeof Worker === "function") return await deriveInWorker(own, new Uint8Array(salt), mKib, t);
  return await deriveHere(own, new Uint8Array(salt), mKib, t);
}
