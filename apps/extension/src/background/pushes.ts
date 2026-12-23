// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// What the background tells the open pages (ADR 0780). A push reports a
// change, never that somebody asked: a status goes out only if it differs
// from the last one, and "items" only after something wrote (or may have) or
// a sync brought something. So a page's request cannot cause the push that
// makes the page ask again.
//
// The last status is what the pages show. So whatever gives a page a status
// (a greeting, an answer) tells it to all pages first (`status`), or a later
// change back to the last one would be taken for no change.

import type { Status } from "../shared/core";
import type { Kind, Push, Reply } from "../shared/protocol";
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

/** Answers of the router's own checks: the handler did nothing. */
const REFUSED: ReadonlySet<unknown> = new Set(["forbidden", "invalid"]);

/** Whether a sync brought something that open pages show. */
export function brought(report: unknown): boolean {
  const r = (report ?? {}) as { pulled?: unknown; newConflicts?: unknown };
  return (typeof r.pulled === "number" && r.pulled > 0) || (typeof r.newConflicts === "number" && r.newConflicts > 0);
}

export class Pushes {
  readonly #ports = new Set<Pick<Port, "postMessage">>();
  /** The last status sent, as text. */
  #last: string | undefined;
  /** A sync ended without a connection and may have brought something. */
  #unsure = false;

  add(port: Pick<Port, "postMessage">): void {
    this.#ports.add(port);
  }

  remove(port: Pick<Port, "postMessage">): void {
    this.#ports.delete(port);
  }

  /** The current status for a page that has just connected. */
  greet(port: Pick<Port, "postMessage">, status: Status): void {
    if (!this.status(status) && this.#ports.has(port)) port.postMessage({ kind: "status", status } satisfies Push);
  }

  /** Tells every page the status if it is a new one; whether it was. */
  status(status: Status): boolean {
    const text = JSON.stringify(status);
    if (text === this.#last) return false;
    this.#last = text;
    this.#send({ kind: "status", status });
    return true;
  }

  /**
   * After every sync: its report, or undefined if it failed. A failed one
   * may have brought something before it failed (in the restore phase every
   * sync ends that way): with a server that answers that is told at once,
   * else with the next sync that works.
   */
  synced(status: Status, report?: unknown): void {
    this.status(status);
    // A locked page shows no items, and asks for them after the unlock.
    if (status.lock !== "unlocked") return;
    const failed = report === undefined;
    if (failed && status.connection === "offline") {
      this.#unsure = true;
      return;
    }
    if (failed || this.#unsure || brought(report)) this.items();
    this.#unsure = false;
  }

  /**
   * After a page's request. A writing one that failed counts as well: an
   * import or emptying the trash may have stopped half way.
   */
  answered(kind: unknown, reply: Reply<unknown>, status: Status): void {
    if (!reply.ok && REFUSED.has(reply.failure.code)) return;
    if (kind === "sync.now") this.synced(status, reply.ok ? reply.value : undefined);
    else if (writes(kind)) this.items();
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
