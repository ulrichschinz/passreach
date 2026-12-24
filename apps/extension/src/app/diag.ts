// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The client's diagnosis steps grouped into the five a browser shows
// (docs/09 §6.6): server reachable → secure connection → server identity
// → sign-in → state of the vault.

import type { ClientError, DiagResult, DiagStep } from "../shared/core";
import type { ShownStatus } from "../shared/protocol";
import { wasRemoved } from "./state";
import type { AppTextId } from "./texts";

export type Shown = { step: AppTextId; outcome: "ok" | "failed" | "skipped" | "pending"; error?: ClientError; pending?: number };

const ORDER: readonly { id: AppTextId; steps: readonly DiagStep[] }[] = [
  { id: "diag-step-reachable", steps: ["dns", "tcp"] },
  { id: "diag-step-secure", steps: ["tls"] },
  { id: "diag-step-identity", steps: ["serverIdentity"] },
  { id: "diag-step-login", steps: ["auth"] },
  { id: "diag-step-vault", steps: ["vault"] },
];

/** Groups the client's steps into the five of 09 §6.6; steps a browser cannot observe drop out. */
export function groupSteps(results: readonly DiagResult[]): Shown[] {
  const out: Shown[] = [];
  for (const g of ORDER) {
    const mine = results.filter((r) => g.steps.includes(r.step) && r.outcome.kind !== "notObservable");
    if (mine.length === 0) continue;
    const failed = mine.find((r) => r.outcome.kind === "failed");
    if (failed !== undefined && failed.outcome.kind === "failed") out.push({ step: g.id, outcome: "failed", error: failed.outcome.error });
    else if (mine.some((r) => r.outcome.kind === "skipped")) out.push({ step: g.id, outcome: "skipped" });
    else out.push({ step: g.id, outcome: "ok" });
  }
  return out;
}


/**
 * The steps as the status says they are (09 §11.7: the true state). The
 * connection check sees the network; the status knows what the client
 * decided about the server's answers and what is still waiting. Where
 * they disagree, the status wins, so the diagnosis never shows a check
 * below the banner that says the server is not ours.
 */
export function reconcile(steps: readonly Shown[], status: ShownStatus): Shown[] {
  const trust = status.trust;
  const fail = (step: AppTextId, error: ClientError) => (s: Shown): Shown => (s.step === step ? { step, outcome: "failed", error } : s);
  let out = [...steps];
  if (status.connection === "offline") out = out.map((s) => (s.step === "diag-step-reachable" && s.outcome === "ok" ? { step: s.step, outcome: "failed", error: status.serverBusy === true ? { kind: "rateLimited", retryAfterSecs: 0 } : { kind: "offline" } } : s));
  if (trust.kind === "serverIdentityMismatch") out = out.map(fail("diag-step-identity", { kind: "serverIdentityMismatch", expected: "", received: "" }));
  if (wasRemoved(status)) out = out.map(fail("diag-step-login", { kind: "deviceRevoked" }));
  else if (trust.kind === "serverUntrusted") out = out.map(fail("diag-step-vault", { kind: "serverUntrusted", reason: trust.reason }));
  if (trust.kind === "grantRejected") out = out.map(fail("diag-step-login", { kind: "grantRejected" }));
  const failed = out.some((s) => s.outcome === "failed");
  // After a failed step, the later ones were not really checked.
  let seenFailure = false;
  out = out.map((s) => {
    if (seenFailure && s.outcome === "ok") return { step: s.step, outcome: "skipped" };
    if (s.outcome === "failed") seenFailure = true;
    return s;
  });
  if (!failed && status.pendingWrites > 0) out = out.map((s) => (s.step === "diag-step-vault" && s.outcome === "ok" ? { step: s.step, outcome: "pending", pending: status.pendingWrites } : s));
  return out;
}
