// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { useEffect, useId, useRef, useState } from "preact/hooks";
import { Icon } from "./Icon";
import { KeyHint, type Key } from "./KeyHint";
import { useText } from "./text";
import { Slip, type Notice } from "./Toast";

export type SyncState =
  | { kind: "connected" }
  | { kind: "pending"; count: number }
  | { kind: "offline"; count?: number }
  /** The server is there but asked this device for a pause (429). */
  | { kind: "busy"; count?: number }
  | { kind: "conflicts"; count: number }
  /** The server was restored from a backup and waits until the user confirms that no device is missing; `count` changes wait with it. */
  | { kind: "restoring"; count: number }
  /** The restored server gets back from this device what it is missing. */
  | { kind: "behind" }
  | { kind: "untrusted" }
  /** This device was removed from the account and only stays readable. */
  | { kind: "removed" }
  /** The account has new keys that this device did not get. */
  | { kind: "noKeys" }
  | { kind: "locked" }
  | { kind: "noAccount" };

export interface Hint {
  keys: readonly Key[];
  label: string;
}

interface StatusThreadProps {
  state: SyncState;
  /** Opens the diagnosis (docs/09 §6.6). */
  onOpen?: () => void;
  /** Sends and fetches changes now; shows the sync button. */
  onSync?: () => Promise<void>;
  /** "Was tun?" in the untrusted banner. */
  onHelp?: () => void;
  /** Contextual key hints, folded behind one "?" key. */
  hints?: readonly Hint[];
  /** A slip rising out of the thread (copy confirmation or quiet hint). */
  notice?: Notice | null;
  /**
   * Show the untrusted banner inside the thread. A view with little height
   * (the popup) puts <UntrustedBanner> at the top of its scrolling content
   * instead, so the banner never takes the list's room.
   */
  banner?: boolean;
}

/** The banner of a state in which this device does not sync until the user does something (docs/09 §6.6); nothing in the others. */
export function UntrustedBanner({ state = "untrusted", onHelp }: { state?: SyncState["kind"]; onHelp?: (() => void) | undefined }) {
  const t = useText();
  if (state !== "untrusted" && state !== "removed" && state !== "noKeys") return null;
  return (
    <div class="pr-thread__banner" role="alert">
      <Icon name="warning-octagon" />
      <span class="pr-thread__banner-text">
        <strong>{t(state === "removed" ? "removed-title" : state === "noKeys" ? "status-grant-rejected-title" : "status-untrusted")}</strong>
        {state === "untrusted" ? <span>{t("conn-identity-title")}</span> : null}
      </span>
      <button type="button" class="pr-thread__help" onClick={onHelp}>
        {t("status-untrusted-action")}
      </button>
    </div>
  );
}

function KeysButton({ hints }: { hints: readonly Hint[] }) {
  const t = useText();
  const id = useId();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (e: PointerEvent) => {
      if (root.current !== null && !root.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", outside);
    return () => {
      document.removeEventListener("pointerdown", outside);
    };
  }, [open]);
  return (
    <div
      class="pr-thread__keys"
      ref={root}
      onKeyDown={(e) => {
        if (e.key === "Escape" && open) {
          e.stopPropagation();
          setOpen(false);
        }
      }}
    >
      <button
        type="button"
        class="pr-thread__keys-button"
        aria-expanded={open ? "true" : "false"}
        aria-controls={id}
        title={t("popup-keys")}
        onClick={() => {
          setOpen(!open);
        }}
      >
        <kbd class="pr-key" aria-hidden="true">
          ?
        </kbd>
        <span class="pr-visually-hidden">{t("popup-keys")}</span>
      </button>
      <div id={id} class="pr-thread__keys-list" hidden={!open}>
        {hints.map((h) => (
          <KeyHint key={h.label} keys={h.keys} label={h.label} />
        ))}
      </div>
    </div>
  );
}

function SyncButton({ onSync }: { onSync: () => Promise<void> }) {
  const t = useText();
  const [busy, setBusy] = useState(false);
  return (
    <button
      type="button"
      class="pr-thread__sync"
      title={t("status-sync")}
      aria-label={t("status-sync")}
      aria-disabled={busy ? "true" : undefined}
      onClick={() => {
        if (busy) return;
        setBusy(true);
        void onSync().finally(() => {
          setBusy(false);
        });
      }}
    >
      <Icon name="arrows-clockwise" />
    </button>
  );
}

/**
 * The 2 px thread at the bottom of every view, with dot and word on the
 * left (docs/09 §6.6). The word always carries the state; colour, dot
 * shape and line style repeat it.
 */
export function StatusThread({ state, onOpen, onSync, onHelp, hints, notice = null, banner = true }: StatusThreadProps) {
  const t = useText();
  const word =
    state.kind === "connected"
      ? t("status-connected")
      : state.kind === "pending"
        ? t("status-pending", { count: state.count })
        : state.kind === "offline"
          ? state.count !== undefined && state.count > 0
            ? t("status-offline-pending", { count: state.count })
            : t("status-offline")
        : state.kind === "busy"
          ? state.count !== undefined && state.count > 0
            ? t("status-busy-pending", { count: state.count })
            : t("status-busy")
          : state.kind === "conflicts"
            ? t("status-conflicts", { count: state.count })
          : state.kind === "restoring"
            ? state.count > 0
              ? t("status-restoring-pending", { count: state.count })
              : t("status-restoring")
          : state.kind === "behind"
            ? t("status-behind")
          : state.kind === "removed"
            ? t("status-removed")
          : state.kind === "locked"
            ? t("status-locked")
            : state.kind === "noAccount"
              ? t("status-no-account")
              : state.kind === "noKeys"
                ? t("status-grant-rejected")
              : t("status-untrusted-short");
  return (
    <footer class={`pr-thread pr-thread--${state.kind}`}>
      <Slip notice={notice} />
      {banner ? <UntrustedBanner state={state.kind} onHelp={onHelp} /> : null}
      <div class="pr-thread__bar">
        <button type="button" class="pr-thread__state" onClick={onOpen} title={t("status-open-diagnosis")}>
          <span class="pr-thread__dot" aria-hidden="true" />
          <span>{word}</span>
        </button>
        {onSync === undefined ? null : <SyncButton onSync={onSync} />}
        {hints === undefined || hints.length === 0 ? null : <KeysButton hints={hints} />}
      </div>
    </footer>
  );
}
