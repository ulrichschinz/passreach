// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The passkey choice dialog (E-09): a web page called
// navigator.credentials.create or get; the background opened this small
// window. The user saves the passkey in PassReach or signs in with one,
// hands the call to the browser or device ("Browser or device"), or
// cancels. Locked: the lock screen first. The master password is asked
// only when the site requires user verification; PassReach never sets the
// UV flag without it. A login keeps one passkey per account of a site: if
// saving would replace one, a second step names the login and the account
// first (SCR-17); only its own button replaces, everything else keeps it.

import { useEffect, useRef, useState } from "preact/hooks";
import { l10n } from "../app/boot";
import { LockScreen } from "../app/LockScreen";
import { failureText, useAppState } from "../app/state";
import { useAppText } from "../app/texts";
import { RequestFailed, request } from "../shared/channel";
import type { PasskeyPending } from "../shared/protocol";
import { Button, InputField, useAnswerGuard } from "../ui";
import { agreed } from "./replace";
import "./passkey.css";

const ceremonyId = new URLSearchParams(location.search).get("id") ?? "";

export function Passkey() {
  const { state, failed, refresh } = useAppState();
  const t = useAppText();
  const [pending, setPending] = useState<PasskeyPending | undefined>(undefined);
  const [gone, setGone] = useState(false);
  const [chosen, setChosen] = useState<string | null>(null);
  /** create: the login the passkey joins; null for a new login. */
  const [target, setTarget] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  /** The item asks for the master password ("ask again"), learned from the client's answer. */
  const [reprompt, setReprompt] = useState(false);
  /** create: the warning step before a stored passkey is replaced. */
  const [warning, setWarning] = useState(false);
  const warningTitle = useRef<HTMLHeadingElement>(null);
  // A held Enter or a double click on "Save" must not answer the warning unseen.
  const guard = useAnswerGuard(warning, "none");
  const lock = state?.status.lock;

  useEffect(() => {
    if (lock === undefined) return;
    request("passkey.pending", { id: ceremonyId }).then(
      (p) => {
        setPending(p);
        if (p.op === "get" && p.candidates.length > 0) setChosen((c) => c ?? p.candidates[0]?.credentialId ?? null);
        // The login with the same account name is the likely home of the passkey.
        if (p.op === "create") setTarget(p.logins.find((l) => l.subtitle !== "" && l.subtitle === p.userName)?.itemId ?? null);
        document.body.dataset["ready"] = "passkey";
      },
      () => {
        setGone(true);
      },
    );
  }, [lock]);

  useEffect(() => {
    if (warning) warningTitle.current?.focus();
  }, [warning]);

  /** `replace`: the stored passkeys the user agreed to replace in the login `itemId`. */
  const decide = async (choice: "passreach" | "browser" | "cancel", itemId: string | null = null, replace: string[] = []) => {
    if (busy) return;
    setBusy(true);
    setError(undefined);
    try {
      await request("passkey.decide", { id: ceremonyId, choice, credentialId: choice === "passreach" ? chosen : null, itemId, replace, password: choice === "passreach" && needsPassword ? password : null });
      window.close();
    } catch (e) {
      if (e instanceof RequestFailed && e.failure.code === "RepromptRequired") setReprompt(true);
      setBusy(false);
      // The login may have got a passkey since the dialog opened (a sync):
      // then the warning is the answer, not the error.
      if (itemId !== null) {
        const now = await request("passkey.pending", { id: ceremonyId }).catch(() => undefined);
        if (now !== undefined) setPending(now);
        const login = now?.logins.find((l) => l.itemId === itemId);
        if (login !== undefined && !agreed(login.replaces, replace)) {
          setWarning(true);
          return;
        }
      }
      setError(failureText(l10n, e));
    }
  };

  /** "Save": the warning first if the chosen login would lose a passkey. */
  const save = () => {
    if ((into?.replaces.length ?? 0) > 0) {
      setError(undefined);
      setWarning(true);
    } else void decide("passreach", create ? target : null);
  };

  if (state === undefined || (lock !== "locked" && pending === undefined && !gone)) {
    return (
      <main class="pr-popup">
        <div class="pr-popup__body">
          <p class="pr-empty" role="status">{failed ? t("common-error") : t("common-loading")}</p>
        </div>
      </main>
    );
  }
  if (gone) {
    return (
      <main class="pr-popup">
        <div class="pr-popup__body pr-passkey">
          <p class="pr-note" role="status">{t("passkey-gone")}</p>
        </div>
      </main>
    );
  }
  if (lock === "locked") {
    return (
      <main class="pr-popup">
        <div class="pr-popup__body">
          <div class="pr-popup__scroll pr-popup__scroll--lock">
            <LockScreen state={state} onUnlocked={refresh} reason={t("passkey-unlock")} />
          </div>
        </div>
      </main>
    );
  }
  if (pending === undefined) return null;
  const create = pending.op === "create";
  const needsPassword = pending.uv === "required" || reprompt;
  const already = create && pending.candidates.length > 0;
  const canUse = create ? !already : chosen !== null;
  const into = create && target !== null ? pending.logins.find((l) => l.itemId === target) : undefined;
  const passwordField = (submit: (() => void) | undefined) =>
    needsPassword && canUse ? <InputField label={t("passkey-password")} type="password" value={password} onInput={setPassword} autoFocus={submit !== undefined} {...(submit === undefined ? {} : { onEnter: submit })} /> : null;
  const errorText =
    error !== undefined ? (
      <p class="pr-error-text" role="alert">
        {error}
      </p>
    ) : null;
  if (warning && into !== undefined && into.replaces.length > 0) {
    const old = into.replaces.find((r) => r.userName !== "")?.userName ?? pending.rpId;
    return (
      <main class="pr-popup">
        <div class="pr-popup__body pr-passkey" data-testid="passkey-replace" onKeyDownCapture={guard.onKeyDownCapture}>
          <h1 class="pr-passkey__title" tabIndex={-1} ref={warningTitle}>
            {t("passkey-replace-title")}
          </h1>
          <p class="pr-passkey__site">
            <span class="pr-muted">{t("passkey-site")}</span> <strong>{pending.rpId}</strong>
          </p>
          <div class="pr-card">
            <p class="pr-note" role="alert">
              {t("passkey-replace-body", { login: into.name, account: old })}
            </p>
            <p class="pr-note">{t("passkey-replace-keep")}</p>
          </div>
          {passwordField(undefined)}
          {errorText}
          <div class="pr-passkey__actions">
            <Button variant="filled" icon="lock-simple" busy={busy} data-guard="" data-testid="passkey-replace-new" onClick={guard.guarded(() => void decide("passreach"))}>
              {t("passkey-replace-new")}
            </Button>
            <Button variant="ruled" tone="danger" data-guard="" data-testid="passkey-replace-confirm" onClick={guard.guarded(() => void decide("passreach", into.itemId, into.replaces.map((r) => r.credentialId)))}>
              {t("passkey-replace-confirm")}
            </Button>
            <Button variant="quiet" data-testid="passkey-replace-back" onClick={() => {
              setWarning(false);
            }}>
              {t("passkey-replace-back")}
            </Button>
            <Button variant="quiet" data-testid="passkey-replace-cancel" onClick={() => void decide("cancel")}>
              {t("passkey-cancel")}
            </Button>
          </div>
        </div>
      </main>
    );
  }
  return (
    <main class="pr-popup">
      <div class="pr-popup__body pr-passkey">
        <h1 class="pr-passkey__title">{create ? t("passkey-create-title") : t("passkey-get-title")}</h1>
        <p class="pr-passkey__site">
          <span class="pr-muted">{t("passkey-site")}</span> <strong data-testid="passkey-rp">{pending.rpId}</strong>
        </p>
        {pending.origin !== `https://${pending.rpId}` ? <p class="pr-note pr-passkey__origin">{pending.origin}</p> : null}
        {create ? (
          <div class="pr-card">
            <p class="pr-note">{t("passkey-create-body", { account: pending.userName === "" ? pending.rpId : pending.userName })}</p>
            {already ? <p class="pr-error-text" role="alert">{t("passkey-already")}</p> : null}
          </div>
        ) : null}
        {create && !already && pending.logins.length > 0 ? (
          <fieldset class="pr-passkey__list">
            <legend class="pr-muted">{t("passkey-where")}</legend>
            <label class="pr-passkey__option">
              <input type="radio" name="target" checked={target === null} onChange={() => {
                setTarget(null);
              }} />
              <span>{t("passkey-new-login")}</span>
            </label>
            {pending.logins.map((l) => (
              <label key={l.itemId} class="pr-passkey__option">
                <input type="radio" name="target" checked={target === l.itemId} onChange={() => {
                  setTarget(l.itemId);
                }} />
                <span>
                  <strong>{l.name}</strong>
                  {l.subtitle === "" ? null : <span class="pr-muted"> · {l.subtitle}</span>}
                </span>
              </label>
            ))}
          </fieldset>
        ) : null}
        {create ? null : pending.candidates.length === 0 ? (
          <div class="pr-card">
            <p class="pr-note">{t("passkey-none")}</p>
          </div>
        ) : (
          <fieldset class="pr-passkey__list">
            <legend class="pr-muted">{t("passkey-choose")}</legend>
            {pending.candidates.map((c) => (
              <label key={c.credentialId} class="pr-passkey__option">
                <input type="radio" name="passkey" checked={chosen === c.credentialId} onChange={() => {
                    setChosen(c.credentialId);
                  }} />
                <span>
                  <strong>{c.userName === "" ? c.name : c.userName}</strong>
                  <span class="pr-muted"> · {c.name}</span>
                </span>
              </label>
            ))}
          </fieldset>
        )}
        {passwordField(save)}
        {errorText}
        <div class="pr-passkey__actions">
          {canUse ? (
            <Button variant="filled" icon="lock-simple" busy={busy} onClick={save}>
              {create ? t("passkey-save") : t("passkey-use")}
            </Button>
          ) : null}
          <Button variant="ruled" onClick={() => void decide("browser")}>
            {t("passkey-browser")}
          </Button>
          <Button variant="quiet" onClick={() => void decide("cancel")}>
            {t("passkey-cancel")}
          </Button>
        </div>
      </div>
    </main>
  );
}
