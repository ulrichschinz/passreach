// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Forgotten master password (R-01, spec/protocol.md §4.4): the recovery
// code and a new master password, typed twice. On a locked device that is
// all (it keeps its id, ADR 0125); a new device also gives the kit link
// from the emergency kit, which names the account and its server. Nothing
// typed here is stored by the page.

import { useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { Status } from "../shared/core";
import { askOrigins, linkOrigins } from "../shared/origins";
import { Button, InputField } from "../ui";
import { l10n } from "./boot";
import { failureKind, failureText } from "./state";
import { useAppText } from "./texts";

export function Recover({ withKit, demo = false, onDone, onBack }: { withKit: boolean; demo?: boolean; onDone: (status: Status) => void; onBack: () => void }) {
  const t = useAppText();
  const [kit, setKit] = useState("");
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const submit = () => {
    if (busy) return;
    setError(undefined);
    if (pw !== again) {
      setError(t("recovery-mismatch"));
      return;
    }
    setBusy(true);
    // The permission prompt for the kit's servers must come from the click.
    const asked: Promise<boolean> = !withKit || demo ? Promise.resolve(true) : askOrigins([...new Set(linkOrigins(kit))]);
    void asked
      .then(async (granted) => {
        if (!granted) {
          setError(t("signin-permission"));
          return;
        }
        const status = await request("recovery.login", { code, newPassword: pw, kit: withKit ? kit : null });
        setCode("");
        setPw("");
        setAgain("");
        setKit("");
        onDone(status);
      })
      .catch((e: unknown) => {
        if (failureKind(e) === "badCredentials") setError(t("recovery-bad-code"));
        else setError(failureText(l10n, e));
      })
      .finally(() => {
        setBusy(false);
      });
  };

  return (
    <div class="pr-signin pr-recover">
      <h2 class="pr-heading">{t("recovery-login-title")}</h2>
      <p class="pr-note">{t("recovery-login-intro")}</p>
      {withKit ? <InputField label={t("recovery-kit-label")} value={kit} type="password" onInput={setKit} autoFocus /> : null}
      <InputField label={t("recovery-code-label")} value={code} type="password" mono onInput={setCode} autoFocus={!withKit} />
      <InputField label={t("recovery-new-password")} value={pw} type="password" onInput={setPw} />
      <InputField label={t("recovery-new-password-again")} value={again} type="password" onInput={setAgain} error={error} onEnter={submit} />
      <div class="pr-actions">
        <Button variant="filled" busy={busy} onClick={submit}>
          {t("recovery-submit")}
        </Button>
        <Button variant="quiet" onClick={onBack}>
          {t("recovery-back")}
        </Button>
      </div>
    </div>
  );
}
