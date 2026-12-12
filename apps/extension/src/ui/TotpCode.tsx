// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// "Docht" (wick, docs/09 §4): the remaining time of a TOTP code as a 2 px
// brass band under the code that shrinks evenly and turns vermilion in the
// last 5 seconds; on a new code the characters flip one by one. Under
// reduced motion there is no band and no flip; the time is a number.

import { useEffect, useRef, useState } from "preact/hooks";
import { motion } from "../../../../design/dist/tokens";
import { Button } from "./Button";
import { useReducedMotion } from "./motion";
import { useText } from "./text";

interface TotpCodeProps {
  code: string;
  /** Seconds per code, usually 30. */
  period?: number;
  /**
   * Seconds left. Omitted: derived from the clock, like a real TOTP. Given:
   * a frozen state (pattern book, screenshots).
   */
  remaining?: number;
  onCopy?: (code: string) => void;
}

const WARN_SECONDS = 5;

function useClockRemaining(period: number, frozen: number | undefined): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (frozen !== undefined) return;
    // Clock step; the band's linear transition uses the same token.
    const timer = window.setInterval(() => {
      setNow(Date.now());
    }, motion.tick);
    return () => {
      window.clearInterval(timer);
    };
  }, [frozen]);
  if (frozen !== undefined) return frozen;
  return period - ((now / 1000) % period);
}

export function TotpCode({ code, period = 30, remaining, onCopy }: TotpCodeProps) {
  const t = useText();
  const reduced = useReducedMotion();
  const left = useClockRemaining(period, remaining);
  const seconds = Math.max(0, Math.ceil(left));
  const warn = left <= WARN_SECONDS;

  // Remember the previous code so only changed characters flip.
  const previous = useRef(code);
  const [flipFrom, setFlipFrom] = useState<string | null>(null);
  useEffect(() => {
    if (previous.current !== code) {
      setFlipFrom(previous.current);
      previous.current = code;
    }
  }, [code]);

  const half = Math.ceil(code.length / 2);
  const chars = Array.from(code);
  return (
    <div class={`pr-totp${warn ? " pr-totp--warn" : ""}`}>
      <div class="pr-totp__row">
        <span class="pr-totp__code">
          <span class="pr-visually-hidden">{`${t("totp-label")} ${code}`}</span>
          {chars.map((c, i) => {
            const flips = !reduced && flipFrom !== null && flipFrom[i] !== c;
            return (
              <span
                key={flips ? `${code}-${String(i)}` : String(i)}
                class={`pr-totp__char${flips ? " pr-totp__char--flip" : ""}${i === half ? " pr-totp__char--gap" : ""}`}
                style={flips ? { "--pr-flip-index": String(i) } : undefined}
                aria-hidden="true"
              >
                {c}
              </span>
            );
          })}
        </span>
        {onCopy === undefined ? null : (
          <Button
            variant="quiet"
            icon="copy"
            iconOnly
            onClick={() => {
              onCopy(code);
            }}
          >
            {t("totp-copy")}
          </Button>
        )}
      </div>
      {reduced ? (
        <span class="pr-totp__seconds">{t("totp-remaining", { seconds })}</span>
      ) : (
        <div class="pr-totp__wick-row">
          <span class="pr-totp__wick" aria-hidden="true">
            <span class="pr-totp__flame" style={{ transform: `scaleX(${String(Math.max(0, Math.min(1, left / period)))})` }} />
          </span>
          {/* In the last seconds the number joins the colour change: never colour alone. */}
          <span class={warn ? "pr-totp__seconds pr-totp__seconds--warn" : "pr-visually-hidden"}>{t("totp-remaining", { seconds })}</span>
        </div>
      )}
    </div>
  );
}
