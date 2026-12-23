// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Asks for the master password: once for one action (`PasswordDialog`), or
// for items with "ask again" (`confirmed`, ADR 0714).

import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { RequestFailed, request, subscribe } from "../shared/channel";
import { Button, Dialog, InputField } from "../ui";
import { l10n } from "./boot";
import { failureText } from "./state";
import { useAppText } from "./texts";

interface Props {
  title: string;
  seal?: ComponentChildren;
  /** The confirming button; the title when absent. */
  action?: string;
  /** Why the password is asked for. */
  note?: string;
  onClose: () => void;
  onPassword: (password: string) => Promise<void>;
  /** More to decide before the password. */
  children?: ComponentChildren;
}

/** Asks for the master password once, for one action (home seal shown, 09 §5). */
export function PasswordDialog({ title, seal, action = title, note, onClose, onPassword, children }: Props) {
  const t = useAppText();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    if (busy || password === "") return;
    setBusy(true);
    try {
      await onPassword(password);
    } catch (e) {
      setError(failureText(l10n, e));
      setPassword("");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      seal={seal}
      actions={
        <>
          <Button variant="ruled" busy={busy} onClick={() => void go()}>
            {action}
          </Button>
          <Button variant="quiet" onClick={onClose}>
            {t("common-cancel")}
          </Button>
        </>
      }
    >
      {note === undefined ? null : <p class="pr-note">{note}</p>}
      {children}
      <InputField label={t("lock-password-label")} type="password" value={password} onInput={setPassword} error={error} autoFocus onEnter={() => void go()} />
    </Dialog>
  );
}

/** Whether the client refused because the item asks for the master password again. */
export function asksAgain(e: unknown): boolean {
  return e instanceof RequestFailed && e.failure.code === "RepromptRequired";
}

/** Opens the dialog of this page; set while its `ConfirmHost` is there. */
let ask: (() => Promise<boolean>) | undefined;

/**
 * Runs a request; if the item asks for the master password again, the page
 * asks for it and the request runs once more. The client decides (its
 * window of five minutes); this only shows the question. Without an answer
 * the refusal stands.
 */
export async function confirmed<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (!asksAgain(e) || ask === undefined || !(await ask())) throw e;
    return run();
  }
}

/** The place of the question on a page; one per page, next to its content. */
export function ConfirmHost() {
  const t = useAppText();
  const [open, setOpen] = useState<{ answer: Promise<boolean>; done: (ok: boolean) => void } | undefined>(undefined);
  /** What had the focus; it gets it back once the dialog is gone (nothing below a modal dialog can take it before). */
  const before = useRef<Element | null>(null);
  useEffect(() => {
    let current: { answer: Promise<boolean>; done: (ok: boolean) => void } | undefined;
    ask = () => {
      if (current !== undefined) return current.answer;
      before.current = document.activeElement;
      let settle: (ok: boolean) => void = () => undefined;
      const answer = new Promise<boolean>((r) => {
        settle = r;
      });
      current = {
        answer,
        done: (ok) => {
          current = undefined;
          setOpen(undefined);
          settle(ok);
        },
      };
      setOpen(current);
      return answer;
    };
    return () => {
      ask = undefined;
      current?.done(false);
    };
  }, []);
  // A lock takes the question away; the lock screen is what counts then.
  useEffect(() => {
    if (open === undefined) {
      if (before.current instanceof HTMLElement) before.current.focus();
      before.current = null;
      return;
    }
    return subscribe((push) => {
      if (push.kind === "status" && push.status.lock !== "unlocked") open.done(false);
    });
  }, [open]);
  if (open === undefined) return null;
  return (
    <div
      onKeyDown={(e) => {
        if (e.key !== "Escape") return;
        // Esc answers the question; it must not close the popup as well.
        e.preventDefault();
        e.stopPropagation();
        open.done(false);
      }}
    >
      <PasswordDialog
        title={t("confirm-access")}
        action={t("confirm-access.action")}
        note={t("confirm-access.note")}
        onClose={() => {
          open.done(false);
        }}
        onPassword={async (password) => {
          await request("access.confirm", { password });
          open.done(true);
        }}
      />
    </div>
  );
}
