// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The lock screen of docs/09 §6.1, shared by popup and vault: greeting by
// the time of day in Fraunces, the home seal (96 px) drawing itself in,
// one field for the master password with the brass focus, "PIN" and
// "Passkey" quietly below when set up. A wrong password does not shake:
// "Das passt nicht." in vermilion and the count of attempts.

import type { Ref } from "preact";
import { useEffect, useState } from "preact/hooks";
import { RequestFailed, request } from "../shared/channel";
import type { Status } from "../shared/core";
import type { AppState } from "../shared/protocol";
import { Button, HomeSeal, InputField, type HomeSealShape } from "../ui";
import { l10n } from "./boot";
import { greetingId } from "./greeting";
import { homeSealShape } from "./homeSeal";
import { failureKind, failureText } from "./state";
import { Recover } from "./Recover";
import { useAppText } from "./texts";

const EMPTY_SEAL: HomeSealShape = { strokeWidth: 6, strokes: [], marks: [] };

interface Props {
  state: AppState;
  onUnlocked: (status: Status) => void;
  /** A sentence above the form, e.g. why unlocking is needed. */
  reason?: string;
  inputRef?: Ref<HTMLInputElement>;
}

export function LockScreen({ state, onUnlocked, reason, inputRef }: Props) {
  const t = useAppText();
  const [mode, setMode] = useState<"password" | "pin">("password");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [note, setNote] = useState<string | undefined>(
    state.lockedBy === "system" ? t("lock-by-system") : state.lockedBy === "idle"
        ? t("lock-by-idle")
        : state.lockedBy === "restart"
          ? t("lock-by-restart")
          : undefined,
  );
  const [shape] = useState(() => (state.homeSeal === undefined ? undefined : homeSealShape(state.homeSeal)));
  const pinAvailable = state.unlock?.pin === true;
  const [recovering, setRecovering] = useState(false);
  useEffect(() => {
    document.body.dataset["ready"] = "lock";
  }, []);
  // Known only after the lock, when this page is there already.
  useEffect(() => {
    if (state.lockedBy === "passwordChange") setNote(t("passwd-unknown"));
  }, [state.lockedBy]);

  const submit = async () => {
    if (busy) return;
    if (value === "") {
      setError(undefined);
      setNote(t("lock-empty"));
      return;
    }
    setBusy(true);
    setNote(undefined);
    try {
      const status = mode === "password" ? await request("lock.password", { password: value }) : await request("lock.pin", { pin: value });
      setValue("");
      setError(undefined);
      onUnlocked(status);
    } catch (e) {
      setValue("");
      const kind = failureKind(e);
      const err = e instanceof RequestFailed ? e.failure.error : undefined;
      if (err?.kind === "wrongPassword") {
        setError(t("lock-wrong"));
        setNote(t("lock-attempts", { count: err.attempts }));
      } else if (err?.kind === "wrongPin") {
        setError(t("lock-pin-wrong", { remaining: err.remaining }));
      } else if (err?.kind === "tooManyAttempts") {
        setError(t("lock-wait", { seconds: err.retryAfterSecs }));
      } else if (kind === "pinUnavailable") {
        setMode("password");
        setError(t("lock-pin-off"));
      } else {
        setError(failureText(l10n, e));
      }
    } finally {
      setBusy(false);
    }
  };

  if (recovering) {
    return (
      <div class="pr-lock">
        <HomeSeal shape={shape ?? EMPTY_SEAL} size="hero" drawn label={t("lock-home-seal-label")} />
        <Recover
          withKit={false}
          onDone={onUnlocked}
          onBack={() => {
            setRecovering(false);
          }}
        />
      </div>
    );
  }

  return (
    <div class="pr-lock">
      <p class="pr-lock__greeting pr-display">{t(greetingId(new Date().getHours()))}</p>
      <HomeSeal shape={shape ?? EMPTY_SEAL} size="hero" drawn unfoldOnMount label={t("lock-home-seal-label")} />
      <h1 class="pr-lock__title">{t("lock-title")}</h1>
      {reason === undefined ? null : <p class="pr-lock__reason">{reason}</p>}
      <div class="pr-lock__form" aria-busy={busy ? "true" : "false"}>
        <InputField
          {...(inputRef === undefined ? {} : { inputRef })}
          label={mode === "password" ? t("lock-password-label") : t("lock-alt-pin")}
          value={value}
          onInput={(v) => {
            setValue(v);
            setNote(undefined);
          }}
          type="password"
          autoFocus
          readOnly={busy}
          error={error}
          note={note}
          onEnter={() => void submit()}
        />
        <Button variant="filled" busy={busy} onClick={() => void submit()}>
          {busy ? t("lock-unlocking") : t("lock-unlock")}
        </Button>
        {pinAvailable || mode === "pin" ? (
          <div class="pr-lock__alt">
            <Button
              variant="quiet"
              onClick={() => {
                setMode(mode === "pin" ? "password" : "pin");
                setValue("");
                setError(undefined);
                setNote(undefined);
              }}
            >
              {mode === "pin" ? t("lock-use-password") : t("lock-alt-pin")}
            </Button>
            {state.unlock?.platformKey === true ? (
              <>
                <span aria-hidden="true">·</span>
                <Button
                  variant="quiet"
                  onClick={() => {
                    setNote(t("common-not-yet"));
                  }}
                >
                  {t("lock-alt-passkey")}
                </Button>
              </>
            ) : null}
          </div>
        ) : null}
        <div class="pr-lock__alt">
          <Button
            variant="quiet"
            onClick={() => {
              setRecovering(true);
            }}
          >
            {t("recovery-forgot")}
          </Button>
        </div>
      </div>
    </div>
  );
}
