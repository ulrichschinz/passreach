// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Key hints as brass key tags (docs/09 §6.2): mono small caps on a brass
// hairline, keys separated by a thin space ("Alt P"), no boxes. Enter is
// the Phosphor key-return glyph, the macOS command key the command glyph;
// the bundled fonts have neither (ADR 0441).

import { Icon } from "./Icon";
import { useText } from "./text";

/** Named keys are localised; anything else is shown as written (one letter). */
export type Key = "enter" | "shift" | "alt" | "esc" | "mod" | (string & {});

export type Platform = "mac" | "other";

/** The platform of this browser, for the "mod" key (Cmd on macOS, Ctrl elsewhere). */
export function detectPlatform(): Platform {
  return /Mac|iPhone|iPad/.test(navigator.platform) ? "mac" : "other";
}

interface KeyHintProps {
  keys: readonly Key[];
  /** What the keys do, for example "Füllen". */
  label?: string;
  /** Override the detected platform (pattern book). */
  platform?: Platform;
}

export function KeyHint({ keys, label, platform = detectPlatform() }: KeyHintProps) {
  const t = useText();
  const key = (k: Key) => {
    switch (k) {
      case "enter":
        return (
          <kbd class="pr-key pr-key--glyph">
            <Icon name="key-return" size="sm" label={t("key-enter")} />
          </kbd>
        );
      case "mod":
        return platform === "mac" ? (
          <kbd class="pr-key pr-key--glyph">
            <Icon name="command" size="sm" label={t("key-cmd")} />
          </kbd>
        ) : (
          <kbd class="pr-key">{t("key-ctrl")}</kbd>
        );
      case "shift":
        return <kbd class="pr-key">{t("key-shift")}</kbd>;
      case "alt":
        return <kbd class="pr-key">{t("key-alt")}</kbd>;
      case "esc":
        return <kbd class="pr-key">{t("key-esc")}</kbd>;
      default:
        return <kbd class="pr-key">{k}</kbd>;
    }
  };
  return (
    <span class="pr-keyhint">
      <span class="pr-keyhint__keys">
        {keys.map((k, i) => (
          <span key={`${k}-${String(i)}`}>{key(k)}</span>
        ))}
      </span>
      {label === undefined ? null : <span class="pr-keyhint__label">{label}</span>}
    </span>
  );
}
