// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Reduced motion as a value for components that change form, not just
// duration (the Docht becomes a number, docs/09 §4). CSS durations follow
// the same signals through design/dist/tokens.css.

import { createContext } from "preact";
import { useContext, useEffect, useState } from "preact/hooks";

/** "reduce" forces reduced motion below a subtree (pattern book switch). */
export const MotionContext = createContext<"system" | "reduce">("system");

const query = "(prefers-reduced-motion: reduce)";

export function useReducedMotion(): boolean {
  const forced = useContext(MotionContext) === "reduce";
  const [system, setSystem] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const update = () => {
      setSystem(mq.matches);
    };
    mq.addEventListener("change", update);
    return () => {
      mq.removeEventListener("change", update);
    };
  }, []);
  return forced || system;
}
