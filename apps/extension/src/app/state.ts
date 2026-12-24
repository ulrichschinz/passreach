// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Page-side state: the background's app state, kept current by the event
// port, and helpers that turn the client's status and failures into what
// the components show.

import { useEffect, useRef, useState } from "preact/hooks";
import { askedToWait } from "../shared/busy";
import type { ClientError, Status } from "../shared/core";
import { RequestFailed, request, subscribe } from "../shared/channel";
import type { AppState, ShownStatus } from "../shared/protocol";
import type { SyncState as ThreadState } from "../ui";
import type { Localizer } from "../i18n";
import { StateFollower } from "./follow";

/** The app state, kept current by the background's pushes (follow.ts); `failed`: why it could not be loaded. */
export function useAppState(l10n: Localizer): { state: AppState | undefined; failed: string | undefined; refresh: () => void } {
  const [state, setState] = useState<AppState | undefined>(undefined);
  const [failed, setFailed] = useState<string | undefined>(undefined);
  const follower = useRef<StateFollower | undefined>(undefined);
  useEffect(() => {
    const f = new StateFollower(
      () => request("app.state", {}),
      setState,
      (e) => {
        setFailed(failureText(l10n, e));
      },
    );
    follower.current = f;
    f.ask();
    const unsubscribe = subscribe((push) => {
      if (push.kind === "status") f.pushed(push.status);
    });
    return () => {
      f.stop();
      unsubscribe();
    };
  }, []);
  return {
    state,
    failed,
    refresh: () => {
      follower.current?.ask();
    },
  };
}

/** This device was removed from the account and stays readable, because it may have something the others lack. */
export function wasRemoved(status: Status): boolean {
  return status.trust.kind === "serverUntrusted" && status.trust.reason === "deviceRemoved";
}

/** The status thread's state for a client status (09 §6.6). */
export function threadState(status: ShownStatus): ThreadState {
  if (status.lock === "noAccount") return { kind: "noAccount" };
  if (status.lock !== "unlocked") return { kind: "locked" };
  const trust = status.trust.kind;
  // Neither is the server's fault (ADR 0799, 0807).
  if (wasRemoved(status)) return { kind: "removed" };
  if (trust === "grantRejected") return { kind: "noKeys" };
  if (trust === "serverUntrusted" || trust === "serverIdentityMismatch") return { kind: "untrusted" };
  if (status.connection === "offline") {
    const kind = status.serverBusy === true ? "busy" : "offline";
    return status.pendingWrites > 0 ? { kind, count: status.pendingWrites } : { kind };
  }
  // After a restore changes wait until the user has confirmed that no device is missing (ADR 0775).
  if (trust === "restoring") return { kind: "restoring", count: status.pendingWrites };
  if (status.conflicts > 0) return { kind: "conflicts", count: status.conflicts };
  if (trust === "serverBehind") return { kind: "behind" };
  if (status.pendingWrites > 0) return { kind: "pending", count: status.pendingWrites };
  return { kind: "connected" };
}

/** The user's text for a failed request: the client's I-01 message, else a calm general one. */
export function failureText(l10n: Localizer, e: unknown): string {
  // The client only knows it as an error of the server; it is none (ADR 0823).
  if (failureKind(e) === "server" && askedToWait((e as RequestFailed).failure.error)) return l10n.format("conn-busy-title");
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
