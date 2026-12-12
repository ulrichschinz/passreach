// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Password rendering (docs/09 §3): letters text.primary, digits brass
// (brass.ink in Papier), symbols patina. The large display puts every
// character in its own cell with its position, in groups of four.

import { useT } from "./strings";

export type CharKind = "letter" | "digit" | "symbol" | "space";

export function charKind(c: string): CharKind {
  if (/\p{Nd}/u.test(c)) return "digit";
  if (/\p{L}/u.test(c)) return "letter";
  if (/\s/u.test(c)) return "space";
  return "symbol";
}

/** Code points, so that astral characters stay whole. */
export function chars(value: string): string[] {
  return Array.from(value);
}

export function PasswordText({ value }: { value: string }) {
  const t = useT();
  return (
    <span class="pr-pw">
      {chars(value).map((c, i) => {
        const kind = charKind(c);
        return kind === "space" ? (
          <span key={i} class="pr-pw__c pr-pw__c--space" role="img" aria-label={t("char-space")} />
        ) : (
          <span key={i} class={`pr-pw__c pr-pw__c--${kind}`}>
            {c}
          </span>
        );
      })}
    </span>
  );
}

export function LargeDisplay({ value }: { value: string }) {
  const t = useT();
  const all = chars(value);
  const groups: string[][] = [];
  for (let i = 0; i < all.length; i += 4) groups.push(all.slice(i, i + 4));
  return (
    <div class="pr-large" role="group" aria-label={t("large-display-label", { length: all.length })}>
      {groups.map((g, gi) => (
        <span key={gi} class="pr-large__group">
          {g.map((c, ci) => {
            const pos = gi * 4 + ci + 1;
            const kind = charKind(c);
            return (
              <span key={ci} class={`pr-large__cell pr-pw__c--${kind}`}>
                <span
                  class="pr-large__char"
                  role={kind === "space" ? "img" : undefined}
                  aria-label={kind === "space" ? t("char-space") : undefined}
                >
                  {kind === "space" ? "" : c}
                </span>
                <span class="pr-large__pos" aria-hidden="true">
                  {pos}
                </span>
              </span>
            );
          })}
        </span>
      ))}
    </div>
  );
}
