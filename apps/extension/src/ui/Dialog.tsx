// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { ComponentChildren } from "preact";
import { useEffect, useId, useRef } from "preact/hooks";
import { Button } from "./Button";
import { useText } from "./text";

interface PanelProps {
  title: string;
  titleId: string;
  /**
   * The Heimsiegel (docs/09 §5). Every dialog that asks for the master
   * password, a PIN or a confirmation shows it.
   */
  seal?: ComponentChildren;
  children: ComponentChildren;
  /** Buttons, main action last. */
  actions: ComponentChildren;
  onClose?: (() => void) | undefined;
}

/** The visual dialog body; also shown inline in the pattern book. */
export function DialogPanel({ title, titleId, seal, children, actions, onClose }: PanelProps) {
  const t = useText();
  return (
    <div class="pr-dialog__panel">
      <div class="pr-dialog__head">
        {seal === undefined ? null : <div class="pr-dialog__seal">{seal}</div>}
        <h2 class="pr-dialog__title" id={titleId}>
          {title}
        </h2>
        {onClose === undefined ? null : (
          <Button variant="quiet" icon="x" iconOnly onClick={onClose}>
            {t("dialog-close")}
          </Button>
        )}
      </div>
      <div class="pr-dialog__body">{children}</div>
      <div class="pr-dialog__actions">{actions}</div>
    </div>
  );
}

interface DialogProps extends Omit<PanelProps, "titleId"> {
  open: boolean;
  onClose: () => void;
}

/**
 * A modal dialog on the native <dialog> element: focus is trapped and Esc
 * closes it without extra code; focus returns to the opener on close.
 */
export function Dialog({ open, onClose, ...panel }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (d === null) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      class="pr-dialog"
      aria-labelledby={titleId}
      onClose={onClose}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      {open ? <DialogPanel {...panel} titleId={titleId} onClose={onClose} /> : null}
    </dialog>
  );
}
