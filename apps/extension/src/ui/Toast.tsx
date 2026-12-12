// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The toast as a "Zettel": a paper slip that rises out of the status
// thread. A copy confirmation carries its own mini Docht counting down the
// 30 seconds until the clipboard is cleared (motion.toast); quiet hints
// ("Wähle zuerst einen Eintrag aus.") have none. The live region exists
// before any message so that screen readers announce it.

import { Icon } from "./Icon";

export interface Notice {
  text: string;
  /** "copied" gets the check and the 30-second Docht; "hint" is quiet. */
  kind: "copied" | "hint";
  /** Changes on every new notice, so the slip and its Docht restart. */
  id: number;
}

interface SlipProps {
  notice: Notice | null;
  /** Lay the slip out in place instead of on top of the thread (pattern book). */
  inline?: boolean;
}

export function Slip({ notice, inline = false }: SlipProps) {
  return (
    <div class={`pr-slip-region${inline ? " pr-slip-region--inline" : ""}`} role="status" aria-live="polite">
      {notice === null ? null : (
        <div key={notice.id} class={`pr-slip pr-slip--${notice.kind}`}>
          <span class="pr-slip__mark">
            <Icon name={notice.kind === "copied" ? "check" : "info"} size="sm" />
          </span>
          <span>{notice.text}</span>
          {notice.kind === "copied" ? <span class="pr-slip__wick" aria-hidden="true" /> : null}
        </div>
      )}
    </div>
  );
}
