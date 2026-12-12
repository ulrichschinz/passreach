// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { ComponentChildren } from "preact";
import { Icon } from "./Icon";
import { useT } from "./strings";

export type SyncState =
  | { kind: "connected" }
  | { kind: "pending"; count: number }
  | { kind: "offline" }
  | { kind: "untrusted" };

interface StatusThreadProps {
  state: SyncState;
  /** Opens the diagnosis (docs/09 §6.6). */
  onOpen?: () => void;
  /** "Was tun?" in the untrusted banner. */
  onHelp?: () => void;
  /** Contextual key hints on the right. */
  children?: ComponentChildren;
}

/**
 * The 2 px thread at the bottom of every view, with dot and word on the
 * left (docs/09 §6.6). The word always carries the state; colour and line
 * style repeat it.
 */
export function StatusThread({ state, onOpen, onHelp, children }: StatusThreadProps) {
  const t = useT();
  const word =
    state.kind === "connected"
      ? t("status-connected")
      : state.kind === "pending"
        ? t("status-pending", { count: state.count })
        : state.kind === "offline"
          ? t("status-offline")
          : t("status-untrusted-short");
  return (
    <footer class={`pr-thread pr-thread--${state.kind}`}>
      {state.kind === "untrusted" ? (
        <div class="pr-thread__banner" role="alert">
          <Icon name="warning-octagon" />
          <span class="pr-thread__banner-text">
            <strong>{t("status-untrusted")}</strong>
            <span>{t("server-not-yours")}</span>
          </span>
          <button type="button" class="pr-thread__help" onClick={onHelp}>
            {t("status-what-to-do")}
          </button>
        </div>
      ) : null}
      <div class="pr-thread__bar">
        <button type="button" class="pr-thread__state" onClick={onOpen} title={t("status-open-diagnosis")}>
          <span class="pr-thread__dot" aria-hidden="true" />
          <span>{word}</span>
        </button>
        {children === undefined ? null : <span class="pr-thread__hints">{children}</span>}
      </div>
    </footer>
  );
}
