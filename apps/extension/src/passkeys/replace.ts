// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Which stored passkeys a registration would replace (SCR-17): a login
// keeps one passkey per relying party and account (user handle). The
// dialog names them before anything is saved; the client refuses a
// replacement the request does not name.

import type { PasskeyReplaced } from "../shared/protocol";
import { b64u, unb64u } from "./codec";

/** The part of the client's PasskeyCandidate this needs. */
export interface Held {
  item: { id: string };
  credentialId: string;
  userName: string;
  userHandle: Uint8Array;
}

/**
 * Of `held` (the passkeys for the ceremony's relying party) those that a
 * registration for `userHandle` (base64url) saved in `itemId` replaces.
 */
export function replacedIn(held: readonly Held[], itemId: string, userHandle: string): PasskeyReplaced[] {
  const bytes = unb64u(userHandle);
  if (bytes === undefined) return [];
  const handle = b64u(bytes);
  return held.filter((p) => p.item.id === itemId && b64u(p.userHandle) === handle).map((p) => ({ credentialId: p.credentialId, userName: p.userName }));
}

/** Whether every passkey in `replaced` is one the user already agreed to lose. */
export function agreed(replaced: readonly PasskeyReplaced[], confirmed: readonly string[]): boolean {
  return replaced.every((r) => confirmed.includes(r.credentialId));
}
