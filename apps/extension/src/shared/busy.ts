// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { ClientError } from "./core";

/** Whether the server refused because it was asked too often (HTTP 429, ADR 0823). */
export function askedToWait(e: ClientError | undefined): boolean {
  return e?.kind === "rateLimited" || (e?.kind === "server" && e.code === "RateLimited");
}
