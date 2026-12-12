// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { Icon } from "./Icon";
import { useT } from "./strings";

/** Named keys are localised; anything else is shown as written (one letter). */
export type Key = "enter" | "shift" | "alt" | "esc" | "mod" | (string & {});

interface KeyHintProps {
  keys: readonly Key[];
  /** What the keys do, for example "Füllen". */
  label?: string;
}

/** A key combination and what it does (docs/09 §6.2). */
export function KeyHint({ keys, label }: KeyHintProps) {
  const t = useT();
  const named = (k: Key) => {
    switch (k) {
      case "enter":
        return (
          <kbd class="pr-key pr-key--icon">
            <Icon name="key-return" size="sm" label={t("key-enter")} />
          </kbd>
        );
      case "shift":
        return <kbd class="pr-key">{t("key-shift")}</kbd>;
      case "alt":
        return <kbd class="pr-key">{t("key-alt")}</kbd>;
      case "esc":
        return <kbd class="pr-key">{t("key-esc")}</kbd>;
      case "mod":
        return <kbd class="pr-key">{t("key-mod")}</kbd>;
      default:
        return <kbd class="pr-key">{k.toUpperCase()}</kbd>;
    }
  };
  return (
    <span class="pr-keyhint">
      <span class="pr-keyhint__keys">
        {keys.map((k, i) => (
          <span key={`${k}-${String(i)}`} class="pr-keyhint__key">
            {i > 0 ? <span class="pr-keyhint__plus" aria-hidden="true">+</span> : null}
            {named(k)}
          </span>
        ))}
      </span>
      {label === undefined ? null : <span class="pr-keyhint__label">{label}</span>}
    </span>
  );
}
