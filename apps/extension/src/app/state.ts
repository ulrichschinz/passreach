// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Page-side state: the background's app state, kept current by the event
// port, and helpers that turn the client's status and failures into what
// the components show.

import { useEffect, useState } from "preact/hooks";
import type { ClientError, Status } from "../shared/core";
import { RequestFailed, request, subscribe } from "../shared/channel";
import type { AppState } from "../shared/protocol";
import type { SyncState as ThreadState } from "../ui";
import type { Localizer } from "../i18n";

/** The app state, refreshed whenever the background reports a new status. */
export function useAppState(): { state: AppState | undefined; failed: boolean; refresh: () => void } {
  const [state, setState] = useState<AppState | undefined>(undefined);
  const [failed, setFailed] = useState(false);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    request("app.state", {}).then(
      (s) => {
        if (live) setState(s);
      },
      () => {
        if (live) setFailed(true);
      },
    );
    return () => {
      live = false;
    };
  }, [tick]);
  useEffect(
    () =>
      subscribe((push) => {
        if (push.kind !== "status") return;
        setState((old) => {
          // A lock or an account change needs the full state (home seal,
          // unlock methods); anything else only replaces the status.
          if (old === undefined || old.status.lock !== push.status.lock) {
            setTick((t) => t + 1);
            return old;
          }
          return { ...old, status: push.status };
        });
      }),
    [],
  );
  return {
    state,
    failed,
    refresh: () => {
      setTick((t) => t + 1);
    },
  };
}

/** The status thread's state for a client status (09 §6.6). */
export function threadState(status: Status): ThreadState {
  if (status.lock === "noAccount") return { kind: "noAccount" };
  if (status.lock !== "unlocked") return { kind: "locked" };
  const trust = status.trust.kind;
  if (trust === "serverUntrusted" || trust === "serverIdentityMismatch" || trust === "grantRejected") return { kind: "untrusted" };
  if (status.connection === "offline") return status.pendingWrites > 0 ? { kind: "offline", count: status.pendingWrites } : { kind: "offline" };
  if (status.conflicts > 0) return { kind: "conflicts", count: status.conflicts };
  if (status.pendingWrites > 0) return { kind: "pending", count: status.pendingWrites };
  return { kind: "connected" };
}

/** The user's text for a failed request: the client's I-01 message, else a calm general one. */
export function failureText(l10n: Localizer, e: unknown): string {
  if (e instanceof RequestFailed && e.failure.message !== undefined) {
    const args: Record<string, string | number> = {};
    for (const a of e.failure.message.args) args[a.name] = a.value.value;
    const text = l10n.tryFormat(e.failure.message.id, args);
    if (text !== undefined) return text;
  }
  if (e instanceof RequestFailed && e.failure.code === "pageChanged") return l10n.format("popup-page-changed");
  return l10n.format("common-error");
}

/** The client error kind of a failed request, if the client failed it. */
export function failureKind(e: unknown): ClientError["kind"] | undefined {
  return e instanceof RequestFailed ? e.failure.error?.kind : undefined;
}

/** Dates as the browser's language writes them (no time zone surprises: the user's own). */
export function formatDate(locale: string, epochSecs: number): string {
  return new Intl.DateTimeFormat(locale, { dateStyle: "medium" }).format(new Date(epochSecs * 1000));
}
