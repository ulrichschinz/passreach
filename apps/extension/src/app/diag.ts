// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The client's diagnosis steps grouped into the five a browser shows
// (docs/09 §6.6): server reachable → secure connection → server identity
// → sign-in → state of the vault.

import type { ClientError, DiagResult, DiagStep } from "../shared/core";
import type { AppTextId } from "./texts";

export type Shown = { step: AppTextId; outcome: "ok" | "failed" | "skipped"; error?: ClientError };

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

