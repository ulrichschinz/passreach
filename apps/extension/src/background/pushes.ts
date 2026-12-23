// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// What the background tells the open pages (ADR 0780). A push reports a
// change, never that somebody asked: a status goes out only if it differs
// from the last one, and "items" only after something wrote or a sync
// brought something. So a page's request cannot cause the push that makes
// the page ask again.

import type { Status } from "../shared/core";
import type { Kind, Push } from "../shared/protocol";
import type { Port } from "../shared/webext";

/** Requests after which the items may be different; reading ones never belong here. */
const WRITES: ReadonlySet<string> = new Set<Kind>([
  "save.answer",
  "gen.save",
  "gen.fillAndSave",
  "totp.add",
  "fill.remember",
  "passkey.decide",
  "transfer.import",
  "vault.create",
  "vault.update",
  "vault.restoreRevision",
  "vault.addAttachment",
  "vault.removeAttachment",
  "vault.resolveConflict",
  "vault.trash",
  "vault.restore",
  "vault.deleteForever",
  "vault.archive",
  "vault.duplicate",
  "vault.emptyTrash",
  "vault.favorite",
]);

export function writes(kind: unknown): boolean {
  return typeof kind === "string" && WRITES.has(kind);
}

/** Whether a sync brought something that open pages show. */
export function brought(report: unknown): boolean {
  const r = (report ?? {}) as { pulled?: unknown; newConflicts?: unknown };
  return (typeof r.pulled === "number" && r.pulled > 0) || (typeof r.newConflicts === "number" && r.newConflicts > 0);
}

export class Pushes {
  readonly #ports = new Set<Pick<Port, "postMessage">>();
  /** The last status sent, as text. */
  #last: string | undefined;

  add(port: Pick<Port, "postMessage">): void {
    this.#ports.add(port);
  }

  remove(port: Pick<Port, "postMessage">): void {
    this.#ports.delete(port);
  }

  /** The current status for a page that has just connected. */
  greet(port: Pick<Port, "postMessage">, status: Status): void {
    if (this.#ports.has(port)) port.postMessage({ kind: "status", status } satisfies Push);
  }

  status(status: Status): void {
    const text = JSON.stringify(status);
    if (text === this.#last) return;
    this.#last = text;
    this.#send({ kind: "status", status });
  }

  items(): void {
    this.#send({ kind: "items" });
  }

  #send(message: Push): void {
    for (const port of this.#ports) {
      try {
        port.postMessage(message);
      } catch {
        this.#ports.delete(port);
      }
    }
  }
}
