// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { Ref } from "preact";
import { useEffect, useId, useState } from "preact/hooks";
import { motion } from "../../../../design/dist/tokens";
import { Button } from "./Button";
import { Icon } from "./Icon";
import { LargeDisplay, PasswordText } from "./PasswordText";
import { useText } from "./text";

/** A secret is masked with a fixed number of dots, so the mask leaks no length. */
export const MASK = "••••••••••••";

interface FieldProps {
  label: string;
  value: string;
  /** Secrets start hidden (docs/09 §11 point 6). */
  secret?: boolean;
  /** Codes, keys and fingerprints use the mono face. */
  mono?: boolean;
  /** Called with the value; the owner copies and clears the clipboard. */
  onCopy?: (value: string) => void;
  /** Show the actions without hover or focus (pattern book). */
  actionsVisible?: boolean;
  /** Start revealed / with the large display open (pattern book). */
  initiallyRevealed?: boolean;
  initiallyLarge?: boolean;
  /**
   * A secret the owner fetches only on demand (E-00): `value` is ignored
   * until Show, Copy or the large display asks for it; until then the field
   * holds nothing but the mask.
   */
  load?: () => Promise<string | undefined>;
}

/**
 * A field of an entry as a quiet row: small label, large value, actions
 * Kopieren · Zeigen · Großanzeige on hover or focus (docs/09 §6.3). The
 * large display shows the secret, so opening it reveals the field and
 * hiding the field closes it: the eye button always tells the truth.
 */
export function Field({ label, value: given, secret = false, mono = secret, onCopy, actionsVisible = false, initiallyRevealed = false, initiallyLarge = false, load }: FieldProps) {
  const t = useText();
  const labelId = useId();
  const [loaded, setLoaded] = useState<string | undefined>(undefined);
  const value = load === undefined ? given : (loaded ?? "");
  /** Runs `then` with the value, fetching it first if it is loaded on demand. */
  const withValue = (then: (v: string) => void) => {
    if (load === undefined || loaded !== undefined) {
      then(value);
      return;
    }
    void load().then((v) => {
      if (v === undefined) return;
      setLoaded(v);
      then(v);
    }, () => undefined);
  };
  const [revealed, setRevealed] = useState(initiallyRevealed || initiallyLarge);
  const [large, setLarge] = useState(initiallyLarge);
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => {
      setCopied(false);
    }, motion.feedback);
    return () => {
      window.clearTimeout(timer);
    };
  }, [copied]);

  const hidden = secret && !revealed;
  const classes = ["pr-field"];
  if (actionsVisible) classes.push("pr-field--actions-visible");
  if (mono) classes.push("pr-field--mono");
  return (
    <div class={classes.join(" ")} role="group" aria-labelledby={labelId}>
      <div class="pr-field__main">
        <span class="pr-field__label" id={labelId}>
          {label}
        </span>
        <span class="pr-field__value">
          {hidden ? (
            <span class="pr-field__mask">
              <span aria-hidden="true">{MASK}</span>
              <span class="pr-visually-hidden">{t("field-hidden")}</span>
            </span>
          ) : secret ? (
            <PasswordText value={value} />
          ) : (
            value
          )}
        </span>
      </div>
      <div class="pr-field__actions">
        {onCopy === undefined ? null : (
          <Button
            variant="quiet"
            icon={copied ? "check" : "copy"}
            iconOnly={!copied}
            onClick={() => {
              withValue((v) => {
                onCopy(v);
                setCopied(true);
              });
            }}
          >
            {copied ? t("field-copied") : t("field-copy")}
          </Button>
        )}
        {secret ? (
          <Button
            variant="quiet"
            icon={revealed ? "eye-slash" : "eye"}
            iconOnly
            aria-pressed={revealed ? "true" : "false"}
            onClick={() => {
              if (revealed) {
                setLarge(false);
                setRevealed(false);
              } else
                withValue(() => {
                  setRevealed(true);
                });
            }}
          >
            {revealed ? t("field-hide") : t("field-show")}
          </Button>
        ) : null}
        {secret ? (
          <Button
            variant="quiet"
            icon="arrows-out-simple"
            iconOnly
            aria-pressed={large ? "true" : "false"}
            onClick={() => {
              if (large) setLarge(false);
              else
                withValue(() => {
                  setRevealed(true);
                  setLarge(true);
                });
            }}
          >
            {t("field-large")}
          </Button>
        ) : null}
      </div>
      {large ? (
        <div class="pr-field__large">
          <LargeDisplay value={value} />
        </div>
      ) : null}
    </div>
  );
}

interface InputFieldProps {
  label: string;
  value: string;
  onInput: (value: string) => void;
  type?: "text" | "password";
  /** Error text in vermilion with a symbol (never colour alone). */
  error?: string | undefined;
  /** Quiet line under the field, for example the attempt counter. */
  note?: string | undefined;
  autoFocus?: boolean;
  /** Font for the typed value: mono for secrets and codes. */
  mono?: boolean;
  onEnter?: () => void;
  /** The owner moves focus here (after locking, after a wrong attempt). */
  inputRef?: Ref<HTMLInputElement> | undefined;
  /** While work is under way: the value stays, focus stays, typing does not. */
  readOnly?: boolean;
}

/** An editable field; password fields get a show/hide toggle. */
export function InputField({ label, value, onInput, type = "text", error, note, autoFocus, mono = type === "password", onEnter, inputRef, readOnly = false }: InputFieldProps) {
  const t = useText();
  const id = useId();
  const [shown, setShown] = useState(false);
  const described = [error === undefined ? null : `${id}-err`, note === undefined ? null : `${id}-note`].filter((x) => x !== null).join(" ");
  return (
    <div class={`pr-input${error === undefined ? "" : " pr-input--error"}${mono ? " pr-input--mono" : ""}`}>
      <label class="pr-input__label" for={id}>
        {label}
      </label>
      <div class="pr-input__box">
        <input
          {...(inputRef === undefined ? {} : { ref: inputRef })}
          id={id}
          class="pr-input__control"
          readOnly={readOnly}
          {...(type === "password" && !shown ? { type: "password" as const } : { type: "text" as const })}
          value={value}
          autoFocus={autoFocus}
          autoComplete={type === "password" ? "current-password" : "off"}
          spellcheck={false}
          aria-invalid={error === undefined ? undefined : "true"}
          aria-describedby={described === "" ? undefined : described}
          onInput={(e) => {
            onInput(e.currentTarget.value);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && onEnter !== undefined) {
              e.preventDefault();
              onEnter();
            }
          }}
        />
        {type === "password" ? (
          <Button
            variant="quiet"
            icon={shown ? "eye-slash" : "eye"}
            iconOnly
            aria-pressed={shown ? "true" : "false"}
            onClick={() => {
              setShown(!shown);
            }}
          >
            {shown ? t("field-hide") : t("field-show")}
          </Button>
        ) : null}
      </div>
      {error === undefined ? null : (
        <p class="pr-input__error" id={`${id}-err`}>
          <Icon name="warning" size="sm" />
          <span>{error}</span>
        </p>
      )}
      {note === undefined ? null : (
        <p class="pr-input__note" id={`${id}-note`}>
          {note}
        </p>
      )}
    </div>
  );
}
