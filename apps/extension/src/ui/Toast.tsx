// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { Icon } from "./Icon";

interface ToastProps {
  /** Current message; null shows nothing but keeps the live region. */
  message: string | null;
  /** Lay the toast out in place instead of floating (pattern book). */
  inline?: boolean;
}

/**
 * Short confirmation above the status thread, for example "Kopiert. In 30
 * Sekunden wieder weg." The live region exists before the message so that
 * screen readers announce it.
 */
export function Toast({ message, inline = false }: ToastProps) {
  return (
    <div class={`pr-toast-region${inline ? " pr-toast-region--inline" : ""}`} role="status" aria-live="polite">
      {message === null ? null : (
        <div class="pr-toast">
          <span class="pr-toast__mark">
            <Icon name="check" size="sm" />
          </span>
          <span>{message}</span>
        </div>
      )}
    </div>
  );
}
