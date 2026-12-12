// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { ComponentChildren } from "preact";
import { Icon, type IconName } from "./Icon";

interface ChipProps {
  children: ComponentChildren;
  /**
   * quiet: discovery chips under an empty Reichweite (docs/09 §6.2), text
   * and glyph only. filter: views and tags above the vault list (§6.3),
   * hairline-bordered, with a pressed state.
   */
  variant?: "quiet" | "filter";
  pressed?: boolean;
  icon?: IconName;
  count?: number;
  onClick?: () => void;
}

/**
 * A fully rounded chip with a small-caps label. Pressed is a brass band
 * along the bottom plus a check mark, never colour alone.
 */
export function Chip({ children, variant = "filter", pressed, icon, count, onClick }: ChipProps) {
  const isPressed = variant === "filter" && pressed === true;
  return (
    <button
      type="button"
      class={`pr-chip pr-chip--${variant}`}
      aria-pressed={variant === "filter" ? (pressed === true ? "true" : "false") : undefined}
      onClick={onClick}
    >
      {isPressed ? <Icon name="check" size="sm" /> : icon === undefined ? null : <Icon name={icon} size="sm" />}
      <span class="pr-chip__label">{children}</span>
      {count === undefined ? null : <span class="pr-chip__count">{count}</span>}
    </button>
  );
}
