// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The answer guard of a confirmation or prompt (critique round 3, N3). A
// card that asks before filling must not be answerable blind: a held Enter
// (key repeat), two quick Enters or a double click would otherwise answer
// it before it was seen. So, after the card opens,
//   - a repeated key never answers it,
//   - Enter and Space answer only after a keyup has been seen (when a key
//     opened the card, that key has to come up first) and motion.guard has
//     passed,
//   - a click answers only if the pointer went down at least motion.guard
//     after the card opened (a press begun at once and released late is
//     still blind; critique round 4, m1).
// motion.guard is a holding time, not motion: reduced motion keeps it.
// Only answers marked data-guard (those that fill or save) are held back;
// Escape, Tab and a safe default such as "Abbrechen" never are.

import { useLayoutEffect, useRef } from "preact/hooks";
import { motion } from "../../../../design/dist/tokens";

/** What opened the card: a key (still down), a pointer, or nothing (shown at once). */
export type OpenedBy = "key" | "pointer" | "none";

export interface AnswerGuard {
  /** Whether a keyboard answer (not a repeat) may be taken now. */
  keyReady: (repeat?: boolean) => boolean;
  /** Whether a click may be taken now; keyboard clicks (detail 0) count as keys. */
  clickReady: (e: { detail: number }) => boolean;
  /**
   * For the card's onKeyDownCapture: swallows Enter and Space on a guarded
   * answer (an element with data-guard) until ready.
   */
  onKeyDownCapture: (e: KeyboardEvent) => void;
  /** Wraps a click handler so it runs only when the guard allows. */
  guarded: (fn: () => void) => (e: { detail: number }) => void;
}

/**
 * `opening` changes whenever the card (re)opens, for example a counter;
 * `openedBy` says how. The clock and the keyup watch start then.
 */
export function useAnswerGuard(opening: unknown, openedBy: OpenedBy): AnswerGuard {
  const openedAt = useRef(performance.now());
  const keyUp = useRef(openedBy !== "key");
  /** When the pointer last went down since the card opened, if it did. */
  const pointerDownAt = useRef<number | undefined>(undefined);
  // A layout effect, so the watch is in place before the next key event.
  useLayoutEffect(() => {
    openedAt.current = performance.now();
    keyUp.current = openedBy !== "key";
    pointerDownAt.current = undefined;
    const up = () => {
      keyUp.current = true;
    };
    const down = () => {
      pointerDownAt.current = performance.now();
    };
    document.addEventListener("keyup", up, true);
    document.addEventListener("pointerdown", down, true);
    return () => {
      document.removeEventListener("keyup", up, true);
      document.removeEventListener("pointerdown", down, true);
    };
  }, [opening, openedBy]);
  const timeUp = () => performance.now() - openedAt.current >= motion.guard;
  const keyReady = (repeat = false) => !repeat && keyUp.current && timeUp();
  // A pointer click counts from its press, not its release.
  const pressedLate = () => pointerDownAt.current !== undefined && pointerDownAt.current - openedAt.current >= motion.guard;
  const clickReady = (e: { detail: number }) => (e.detail === 0 ? keyUp.current && timeUp() : pressedLate());
  return {
    keyReady,
    clickReady,
    onKeyDownCapture: (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      if (!(e.target instanceof Element) || e.target.closest("[data-guard]") === null) return;
      if (keyReady(e.repeat)) return;
      e.preventDefault();
      e.stopPropagation();
    },
    guarded: (fn) => (e) => {
      if (clickReady(e)) fn();
    },
  };
}
