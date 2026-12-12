// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { ButtonHTMLAttributes, ComponentChildren } from "preact";
import { Icon, type IconName } from "./Icon";

type Variant = "filled" | "ruled" | "quiet";

interface ButtonProps extends Omit<ButtonHTMLAttributes, "icon" | "class"> {
  /**
   * filled: the one brass surface of a view, its main action (docs/09 §2.2
   * allows at most one). ruled: a secondary action set like letterpress,
   * text on a line.control rule. quiet: text only.
   */
  variant: Variant;
  /** danger: vermilion, for destructive actions (revoke, delete). */
  tone?: "default" | "danger";
  icon?: IconName;
  /** Icon-only button: the children are the accessible name, shown as tooltip. */
  iconOnly?: boolean;
  children: ComponentChildren;
  /**
   * Work is under way (unlocking takes up to 2 s by design): the button
   * keeps its place and focus, ignores clicks, says so (aria-disabled,
   * aria-busy) and runs a thin brass line along its edge. The caller
   * passes the busy label as children ("Wird entsperrt …").
   */
  busy?: boolean;
}

export function Button({ variant, tone = "default", icon, iconOnly = false, busy = false, children, type = "button", onClick, ...rest }: ButtonProps) {
  const classes = ["pr-button", `pr-button--${variant}`];
  if (busy) classes.push("pr-button--busy");
  if (tone === "danger") classes.push("pr-button--danger");
  if (iconOnly) classes.push("pr-button--icon-only");
  return (
    <button
      {...rest}
      type={type}
      class={classes.join(" ")}
      aria-disabled={busy ? "true" : rest["aria-disabled"]}
      aria-busy={busy ? "true" : undefined}
      onClick={(e) => {
        if (busy) {
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
      data-brass-fill={variant === "filled" ? "" : undefined}
      title={iconOnly && typeof children === "string" ? children : undefined}
    >
      {icon === undefined ? null : <Icon name={icon} />}
      {iconOnly ? <span class="pr-visually-hidden">{children}</span> : <span class="pr-button__label">{children}</span>}
    </button>
  );
}
