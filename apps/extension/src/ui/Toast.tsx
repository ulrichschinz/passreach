// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The toast as a "Zettel": a paper slip that rises out of the status
// thread. A copy confirmation carries its own mini Docht counting down to
// the moment the clipboard is cleared (motion.toast); quiet hints ("Wähle
// zuerst einen Eintrag aus.") have none and leave after motion.hint. The
// countdown is derived from the real clear time, so a slip that is shown
// again (after lock and unlock, after a re-render) resumes where the clock
// is, and a slip whose time is over is not shown at all. When the time is
// up the slip sinks back into the thread. The live region exists before
// any message so that screen readers announce it.

import { useEffect, useMemo, useState } from "preact/hooks";
import { motion } from "../../../../design/dist/tokens";
import { Icon } from "./Icon";

export interface Notice {
  text: string;
  /** "copied" gets the check and the Docht; "hint" is quiet. */
  kind: "copied" | "hint";
  /** "warning": the copy went out for an entry of another site. */
  tone?: "default" | "warning";
  /** Changes on every new notice, so the slip and its Docht restart. */
  id: number;
  /**
   * Epoch milliseconds when the slip leaves (for "copied": when the
   * clipboard is cleared). Omitted: the slip stays (pattern book specimen).
   */
  until?: number;
}

/** A notice that leaves after its kind's holding time (motion.toast or motion.hint). */
export function timedNotice(text: string, kind: Notice["kind"], id: number, tone: Notice["tone"] = "default"): Notice {
  return { text, kind, tone, id, until: Date.now() + (kind === "copied" ? motion.toast : motion.hint) };
}

interface SlipProps {
  notice: Notice | null;
  /** Lay the slip out in place instead of on top of the thread (pattern book). */
  inline?: boolean;
}

type Phase = "shown" | "leaving" | "gone";

export function Slip({ notice, inline = false }: SlipProps) {
  const until = notice?.until;
  // An expired notice starts gone, so it never flashes up on a remount.
  const [phase, setPhase] = useState<Phase>(() => (until !== undefined && Date.now() >= until ? "gone" : "shown"));
  useEffect(() => {
    setPhase("shown");
    if (until === undefined) return;
    const left = until - Date.now();
    if (left <= 0) {
      setPhase("gone");
      return;
    }
    let sink = 0;
    const leave = window.setTimeout(() => {
      setPhase("leaving");
      sink = window.setTimeout(() => {
        setPhase("gone");
      }, motion.layer);
    }, left);
    return () => {
      window.clearTimeout(leave);
      window.clearTimeout(sink);
    };
  }, [notice?.id, until]);

  const visible = notice !== null && phase !== "gone";
  // The Docht starts part-way down when the slip is shown late. Measured
  // once per notice and mount: the running animation keeps its own clock.
  const elapsed = useMemo(() => (until === undefined ? 0 : Math.max(0, motion.toast - (until - Date.now()))), [notice?.id, until]);
  const classes = ["pr-slip", `pr-slip--${notice?.kind ?? "hint"}`];
  if (notice?.tone === "warning") classes.push("pr-slip--warning");
  if (phase === "leaving") classes.push("pr-slip--leaving");
  return (
    <div class={`pr-slip-region${inline ? " pr-slip-region--inline" : ""}`} role="status" aria-live="polite">
      {!visible ? null : (
        <div key={notice.id} class={classes.join(" ")}>
          <span class="pr-slip__mark">
            <Icon name={notice.tone === "warning" ? "warning" : notice.kind === "copied" ? "check" : "info"} size="sm" />
          </span>
          <span>{notice.text}</span>
          {notice.kind === "copied" ? <span class="pr-slip__wick" aria-hidden="true" style={{ animationDelay: `-${String(elapsed)}ms` }} /> : null}
        </div>
      )}
    </div>
  );
}
