// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Dedicated worker for one password derivation (Firefox event page, see
// kdf.ts). The event page terminates it after the reply.

import { deriveHere } from "./kdf";

interface KdfRequest {
  password: Uint8Array;
  salt: Uint8Array;
  mKib: number;
  t: number;
}

self.onmessage = (e: MessageEvent<KdfRequest>) => {
  const { password, salt, mKib, t } = e.data;
  deriveHere(password, salt, mKib, t).then(
    (out) => {
      self.postMessage({ ok: true, out }, { transfer: [out.buffer] });
    },
    (err: unknown) => {
      const code = typeof err === "object" && err !== null && "code" in err ? String(err.code) : "error";
      self.postMessage({ ok: false, error: code });
    },
  );
};
