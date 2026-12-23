// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Setup (docs/09 §6.5, 07 §4.1): a full page in a tab, five calm steps
// with the progress as grid dots that join as the steps are done: connect
// the server (fingerprint as four word groups and as a sigil) → master
// password → emergency kit → home seal → quick unlock and import. Every
// step has exactly one main action. E-02 completes the flow (print page,
// PIN, passkey, import, pairing); E-00 shows it on the fake client.

import { useEffect, useRef, useState } from "preact/hooks";
import { RequestFailed, request } from "../shared/channel";
import type { EmergencyKit, InviteInfo, PairingSession } from "../shared/core";
import type { ExtMode } from "../shared/protocol";
import { askOrigins, linkOrigins } from "../shared/origins";
import { webext } from "../shared/webext";
import { Button, Field, HomeSeal, InputField, Sigil, StatusThread, timedNotice, type Notice } from "../ui";
import { l10n } from "../app/boot";
import { homeSealShape } from "../app/homeSeal";
import { SignIn } from "../app/SignIn";
import { failureKind, failureText, useAppState } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import { KIT_FILE_NAME, downloadText, kitText, type KitLabels } from "./kitFile";
import { masterPasswordStrength } from "./strength";

/** The fake client's sample invitation (ADR 0576), offered only in the demo build. */
const DEMO_INVITE =
  "passreach:invite?u=https%3A%2F%2Fvault.home.test,https%3A%2F%2Fvault-standby.home.test%3A8443&f=FA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4A&t=FAKEINVITEVALIDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const STEPS: readonly AppTextId[] = ["setup-step-server", "setup-step-password", "setup-step-kit", "setup-step-home-seal", "setup-step-quick"];
type Step = 0 | 1 | 2 | 3 | 4 | 5;

function Dots({ step }: { step: Step }) {
  const t = useAppText();
  return (
    <ol class="pr-setup__dots" aria-label={t("setup-progress", { step: Math.min(step + 1, STEPS.length), total: STEPS.length })}>
      {STEPS.flatMap((id, i) => [
        ...(i === 0 ? [] : [<li key={`j${String(i)}`} class="pr-setup__join" aria-hidden="true" data-state={i <= step ? "done" : "open"} />]),
        <li key={id} class="pr-setup__dot" data-state={i < step ? "done" : i === step ? "current" : "open"} aria-current={i === step ? "step" : undefined}>
          <span class="pr-visually-hidden">{t(id)}</span>
        </li>,
      ])}
    </ol>
  );
}

function openVault(): void {
  const api = webext();
  if (api !== undefined) void api.tabs.create({ url: api.runtime.getURL("vault.html") });
}

export function SetupApp() {
  const t = useAppText();
  const { state } = useAppState(l10n);
  const [step, setStep] = useState<Step>(0);
  const [started, setStarted] = useState(false);
  const [link, setLink] = useState("");
  const [invite, setInvite] = useState<(InviteInfo & { sigilSvg: string }) | undefined>(undefined);
  const [mismatch, setMismatch] = useState(false);
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [suggested, setSuggested] = useState<string | undefined>(undefined);
  const [kit, setKit] = useState<EmergencyKit | undefined>(undefined);
  const [kitStored, setKitStored] = useState(false);
  const [kitKept, setKitKept] = useState(false);
  const [mode, setMode] = useState<ExtMode | undefined>(undefined);
  // The print sheet exists in the page only while the print dialog is open,
  // so the secret key is not left in clear in the DOM (08 §11).
  const [printing, setPrinting] = useState(false);
  useEffect(() => {
    if (!printing) return;
    const done = () => {
      setPrinting(false);
    };
    window.addEventListener("afterprint", done, { once: true });
    const frame = requestAnimationFrame(() => {
      window.print();
    });
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("afterprint", done);
    };
  }, [printing]);
  const [seal, setSeal] = useState<string | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [signIn, setSignIn] = useState(false);
  const [joining, setJoining] = useState<PairingSession | undefined>(undefined);
  const [notice, setNotice] = useState<Notice | null>(null);
  const noticeId = useRef(0);
  const heading = useRef<HTMLHeadingElement>(null);

  // "Join with a pairing code" (new-device side, 08 §7.1): the code goes in
  // the link field; the safety number must match the existing device's.
  const join = async () => {
    if (busy || link.trim() === "") return;
    setBusy(true);
    setError(undefined);
    try {
      setJoining(await request("setup.pair", { link: link.trim() }));
    } catch (e) {
      setError(failureText(l10n, e));
    } finally {
      setBusy(false);
    }
  };
  const answerPair = async (matches: boolean) => {
    if (joining === undefined || busy) return;
    setBusy(true);
    try {
      await request("setup.confirmPair", { id: joining.id, matches });
      setJoining(undefined);
      if (matches) setStep(5);
    } catch (e) {
      setError(failureText(l10n, e));
      setJoining(undefined);
    } finally {
      setBusy(false);
    }
  };

  const say = (text: string) => {
    noticeId.current += 1;
    setNotice(timedNotice(text, "hint", noticeId.current));
  };

  // A device that already has an account has nothing to set up.
  useEffect(() => {
    if (state === undefined || started) return;
    setStarted(true);
    if (state.status.lock !== "noAccount") setStep(5);
    document.body.dataset["ready"] = "setup";
  }, [state]);

  useEffect(() => {
    heading.current?.focus();
    setError(undefined);
  }, [step]);

  // Asks for the invited server's host permission straight from the click
  // (user gesture), then reads the invitation.
  const connect = () => {
    const asked = state?.demo === true ? Promise.resolve(true) : askOrigins(linkOrigins(link));
    void run(async () => {
      if (!(await asked)) {
        setError(t("signin-permission"));
        return;
      }
      setInvite(await request("setup.invite", { link: link.trim() }));
    });
  };

  const run = async (fn: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError(undefined);
    try {
      await fn();
    } catch (e) {
      const err = e instanceof RequestFailed ? e.failure.error : undefined;
      if (err?.kind === "passwordTooShort") setError(t("setup-password-too-short", { min: err.min }));
      else if (failureKind(e) === "inviteInvalid") setError(t("setup-server-link-expired"));
      else if (failureKind(e) === "invalidInput") setError(t("setup-server-link-unusable"));
      else setError(failureText(l10n, e));
    } finally {
      setBusy(false);
    }
  };

  let body;
  if (step === 0 && signIn) {
    body = (
      <>
        <SignIn
          demo={state?.demo === true}
          onDone={() => {
            setSignIn(false);
            say(t("signin-done"));
            setStep(5);
          }}
        />
        <div>
          <Button variant="quiet" onClick={() => { setSignIn(false); }}>
            {t("setup-back")}
          </Button>
        </div>
      </>
    );
  } else if (step === 0) {
    body = (
      <>
        <p class="pr-note">{t("setup-server-intro")}</p>
        {invite === undefined ? (
          <>
            <InputField label={t("setup-server-link-label")} value={link} mono onInput={setLink} error={error} autoFocus onEnter={() => { connect(); }} />
            {state?.demo === true ? (
              <div class="pr-demo">
                <p>{t("setup-demo-note")}</p>
                <div>
                  <Button variant="ruled" onClick={() => { setLink(DEMO_INVITE); }}>
                    {t("setup-demo-use")}
                  </Button>
                </div>
              </div>
            ) : null}
            <div class="pr-actions">
              <Button variant="filled" busy={busy} onClick={() => { connect(); }}>
                {t("setup-server-connect")}
              </Button>
              <Button variant="quiet" onClick={() => { setSignIn(true); }}>
                {t("setup-have-account")}
              </Button>
              <Button variant="quiet" busy={busy} onClick={() => { void join(); }}>
                {t("setup-pair-join")}
              </Button>
            </div>
            {joining === undefined ? null : (
              <div class="pr-demo">
                <p>{t("setup-pair-compare")}</p>
                <p class="pr-mono" data-safety-number="">{joining.safetyNumber}</p>
                <div class="pr-actions">
                  <Button variant="filled" busy={busy} onClick={() => { void answerPair(true); }}>
                    {t("device-pair-match")}
                  </Button>
                  <Button variant="quiet" onClick={() => { void answerPair(false); }}>
                    {t("device-pair-mismatch")}
                  </Button>
                </div>
              </div>
            )}
          </>
        ) : (
          <>
            <div class="pr-item__head">
              <Sigil source={{ kind: "svg", svg: invite.sigilSvg }} size="detail" />
              <ul class="pr-item__list pr-mono">
                {invite.serverUrls.map((u) => (
                  <li key={u}>{u}</li>
                ))}
              </ul>
            </div>
            <p class="pr-note">{t("setup-server-fingerprint-intro")}</p>
            <ul class="pr-fingerprint">
              {invite.fingerprint.map((g, i) => (
                <li key={`${g}-${String(i)}`}>{g}</li>
              ))}
            </ul>
            {mismatch ? <p class="pr-error-text" role="alert">{t("setup-server-mismatch-help")}</p> : null}
            <div class="pr-actions">
              <Button variant="filled" onClick={() => { setStep(1); }}>
                {t("setup-server-fingerprint-match")}
              </Button>
              <Button variant="quiet" onClick={() => { setMismatch(true); }}>
                {t("setup-server-fingerprint-mismatch")}
              </Button>
            </div>
          </>
        )}
      </>
    );
  } else if (step === 1) {
    const differ = repeat !== "" && repeat !== password;
    body = (
      <>
        <p class="pr-note">{t("setup-password-intro")}</p>
        <InputField label={t("setup-password-label")} type="password" value={password} onInput={setPassword} autoFocus />
        {password === "" ? null : (
          <p class={`pr-note pr-generator__bits pr-generator__bits--${masterPasswordStrength(password)}`} data-strength={masterPasswordStrength(password)} aria-live="polite">
            {t("setup-password-strength", { strength: t(`generator.${masterPasswordStrength(password)}`) })}
          </p>
        )}
        <InputField label={t("setup-password-repeat")} type="password" value={repeat} onInput={setRepeat} error={differ ? t("setup-password-different") : error} />
        {suggested === undefined || suggested !== password ? null : (
          <div class="pr-card">
            <Field label={t("setup-password-suggested")} value={suggested} secret mono />
            <p class="pr-note">{t("setup-password-suggest-note")}</p>
          </div>
        )}
        <div class="pr-actions">
          <Button
            variant="ruled"
            onClick={() =>
              void run(async () => {
                const p = await request("setup.suggest", {});
                setSuggested(p);
                setPassword(p);
                setRepeat(p);
              })
            }
          >
            {t("setup-password-suggest")}
          </Button>
          <Button
            variant="filled"
            busy={busy}
            onClick={() =>
              void run(async () => {
                if (password !== repeat) {
                  setError(t("setup-password-different"));
                  return;
                }
                const k = await request("setup.create", { link: link.trim(), password });
                // The master password leaves the page's state at once.
                setPassword("");
                setRepeat("");
                setSuggested(undefined);
                setKit(k);
                setStep(2);
              })
            }
          >
            {busy ? t("common-loading") : t("setup-next")}
          </Button>
        </div>
      </>
    );
  } else if (step === 2 && kit !== undefined) {
    const labels: KitLabels = {
      title: t("setup-kit-sheet-title"),
      intro: t("setup-kit-sheet-intro"),
      account: t("setup-kit-account"),
      secret: t("setup-kit-secret"),
      servers: t("settings-server"),
      fingerprint: t("settings-server-fingerprint"),
      genesis: t("setup-kit-genesis"),
      created: t("setup-kit-created"),
      link: t("setup-kit-link"),
    };
    const created = new Date(kit.createdAt * (kit.createdAt < 1e12 ? 1000 : 1)).toLocaleString(l10n.locale);
    body = (
      <>
        <p class="pr-note">{t("setup-kit-intro")}</p>
        <div class="pr-card">
          <Field label={t("setup-kit-account")} value={kit.accountId} mono />
          <Field label={t("setup-kit-secret")} value={kit.secretKey} secret />
          <Field label={t("settings-server")} value={kit.serverUrls.join(" · ")} mono />
        </div>
        <div class="pr-actions">
          <Button
            variant="ruled"
            onClick={() => {
              setKitKept(true);
              setPrinting(true);
            }}
          >
            {t("setup-kit-print")}
          </Button>
          <Button
            variant="ruled"
            onClick={() => {
              downloadText(KIT_FILE_NAME, kitText(kit, labels, created));
              setKitKept(true);
              say(t("setup-kit-saved"));
            }}
          >
            {t("setup-kit-save")}
          </Button>
        </div>
        {kitKept ? null : <p class="pr-note">{t("setup-kit-keep-first")}</p>}
        {!printing ? null : <section class="pr-kit-sheet" aria-hidden="true">
          <h2>{labels.title}</h2>
          <p>{labels.intro}</p>
          <dl>
            <dt>{labels.account}</dt>
            <dd class="pr-mono">{kit.accountId}</dd>
            <dt>{labels.secret}</dt>
            <dd class="pr-mono">{kit.secretKey}</dd>
            <dt>{labels.servers}</dt>
            <dd class="pr-mono">{kit.serverUrls.join(" , ")}</dd>
            <dt>{labels.fingerprint}</dt>
            <dd class="pr-mono">{kit.serverFingerprint.join(" ")}</dd>
            <dt>{labels.genesis}</dt>
            <dd class="pr-mono">{kit.genesisHash}</dd>
            <dt>{labels.created}</dt>
            <dd>{created}</dd>
            <dt>{labels.link}</dt>
            <dd class="pr-mono">{kit.link}</dd>
          </dl>
        </section>}
        <label class="pr-choice">
          <input
            type="checkbox"
            checked={kitStored}
            onChange={(e) => {
              setKitStored(e.currentTarget.checked);
            }}
          />
          <span>{t("setup-kit-confirm")}</span>
        </label>
        {error === undefined ? null : <p class="pr-error-text">{error}</p>}
        <div class="pr-actions">
          <Button
            variant="filled"
            busy={busy}
            onClick={() =>
              void run(async () => {
                if (!kitStored) {
                  setError(t("setup-kit-confirm-first"));
                  return;
                }
                await request("setup.kitStored", {});
                setKit(undefined);
                setSeal((await request("app.state", {})).homeSeal);
                setStep(3);
              })
            }
          >
            {t("setup-next")}
          </Button>
        </div>
      </>
    );
  } else if (step === 3) {
    const shape = seal === undefined ? undefined : homeSealShape(seal);
    body = (
      <>
        {shape === undefined ? null : <HomeSeal shape={shape} size="hero" drawn unfoldOnMount label={t("lock-home-seal-label")} />}
        <p class="pr-note">{t("setup-home-seal-intro")}</p>
        <p class="pr-note">{t("setup-home-seal-note")}</p>
        <div class="pr-actions">
          <Button variant="filled" onClick={() => { setStep(4); }}>
            {t("setup-next")}
          </Button>
        </div>
      </>
    );
  } else if (step === 4) {
    body = (
      <>
        <p class="pr-note">{t("setup-mode-intro")}</p>
        <div class="pr-setting__options" role="radiogroup" aria-label={t("settings-save-offer")}>
          {(["strict", "comfort"] as const).map((v) => (
            <label key={v} class="pr-choice">
              <input
                type="radio"
                name="setup-mode"
                checked={(mode ?? state?.mode) === v}
                onChange={() => {
                  // The permission prompt must come straight from the click (user gesture).
                  const api = webext();
                  const asked: Promise<boolean> = v !== "comfort" || state?.demo === true || api?.permissions === undefined ? Promise.resolve(true) : api.permissions.request({ origins: ["https://*/*", "http://*/*"] });
                  void run(async () => {
                    if (!(await asked)) {
                      say(t("settings-save-offer-denied"));
                      return;
                    }
                    await request("mode.set", { mode: v });
                    setMode(v);
                  });
                }}
              />
              <span>{t(v === "comfort" ? "settings-save-offer-comfort" : "settings-save-offer-strict")}</span>
            </label>
          ))}
        </div>
        {error === undefined ? null : <p class="pr-error-text">{error}</p>}
        <p class="pr-note">{t("setup-quick-intro")}</p>
        <div class="pr-actions">
          <Button variant="ruled" onClick={() => { say(t("common-not-yet")); }}>
            {t("setup-quick-pin")}
          </Button>
          <Button variant="ruled" onClick={() => { say(t("common-not-yet")); }}>
            {t("setup-quick-passkey")}
          </Button>
        </div>
        <p class="pr-note">{t("setup-import-offer")}</p>
        <div class="pr-actions">
          <Button variant="ruled" onClick={() => { say(t("common-not-yet")); }}>
            {t("setup-import")}
          </Button>
        </div>
        <div class="pr-actions">
          <Button variant="filled" onClick={() => { setStep(5); }}>
            {t("setup-later")}
          </Button>
        </div>
      </>
    );
  } else {
    body = (
      <>
        <p class="pr-note">{t("setup-done")}</p>
        <div class="pr-actions">
          <Button variant="filled" onClick={openVault}>
            {t("setup-done-action")}
          </Button>
        </div>
      </>
    );
  }

  const title = signIn && step === 0 ? t("signin-title") : step < STEPS.length ? t(STEPS[step] ?? "setup-title") : t("setup-title");
  return (
    <div class="pr-shell">
      <header class="pr-shell__head">
        <p class="pr-shell__brand">passreach</p>
        <p class="pr-shell__title">{t("setup-title")}</p>
      </header>
      <main class="pr-shell__main">
        <div class="pr-setup">
          <Dots step={step} />
          {step < STEPS.length ? <p class="pr-setup__step">{t("setup-progress", { step: step + 1, total: STEPS.length })}</p> : null}
          <h1 class="pr-page__title" tabIndex={-1} ref={heading}>
            {title}
          </h1>
          {body}
          {step > 0 && step < 2 ? (
            <div>
              <Button variant="quiet" onClick={() => { setStep(0); setInvite(undefined); setMismatch(false); }}>
                {t("setup-back")}
              </Button>
            </div>
          ) : null}
        </div>
      </main>
      <StatusThread state={{ kind: "locked" }} notice={notice} />
    </div>
  );
}
