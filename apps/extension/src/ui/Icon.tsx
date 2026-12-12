// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import spriteUrl from "../../../../design/icons/sprite.svg?no-inline";
import type { IconName } from "../../../../design/icons/icons";

export type { IconName };

interface IconProps {
  name: IconName;
  /** "md" is the Phosphor size of docs/09 §4 (20 px); "sm" is for chips and hints. */
  size?: "md" | "sm";
  /** Accessible name; without it the icon is decorative and hidden. */
  label?: string;
}

/** A Phosphor icon (style regular) from the bundled sprite. */
export function Icon({ name, size = "md", label }: IconProps) {
  return (
    <svg
      class={`pr-icon pr-icon--${size}`}
      aria-hidden={label === undefined ? "true" : undefined}
      role={label === undefined ? undefined : "img"}
      aria-label={label}
      focusable="false"
    >
      <use href={`${spriteUrl}#pr-i-${name}`} />
    </svg>
  );
}
