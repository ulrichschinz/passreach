// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The diagnosis behind the status thread (docs/09 §6.6): the steps a
// browser can observe (server reachable → secure connection → server
// identity → sign-in → state of the vault), each with a check or an
// explanation of what to do. The detailed diagnosis is `passreach doctor`.

import { useEffect, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { ClientError, Status } from "../shared/core";
import { groupSteps, type Shown } from "../app/diag";
import { Icon } from "../ui";
import { l10n } from "../app/boot";
import { failureText } from "../app/state";
import { useAppText } from "../app/texts";

function errorText(t: ReturnType<typeof useAppText>, error: ClientError | undefined): string {
  switch (error?.kind) {
    case "offline":
      return `${t("conn-offline-title")} ${t("conn-offline-body")}`;
    case "serverIdentityMismatch":
      return `${t("conn-identity-body")} ${t("conn-identity-help")}`;
    case "serverUntrusted":
      return t("conn-rollback-body");
    case "sessionExpired":
      return t("diag-login-expired");
    case "deviceRevoked":
      return t("diag-login-revoked");
    default:
      return t("common-error");
  }
}

export function Diagnosis({ status }: { status: Status }) {
  const t = useAppText();
  const [steps, setSteps] = useState<Shown[] | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  useEffect(() => {
    request("diag.check", {}).then(
      (r) => {
        setSteps(groupSteps(r));
        document.body.dataset["ready"] = "diagnosis";
      },
      (e: unknown) => {
        setError(failureText(l10n, e));
      },
    );
  }, [status.trust.kind, status.connection]);
  return (
    <div class="pr-page">
      {status.trust.kind === "serverIdentityMismatch" || status.trust.kind === "serverUntrusted" ? (
        <div class="pr-card" role="alert">
          <p class="pr-diag__bad">
            <strong>{t("conn-identity-title")}</strong>
          </p>
          <p class="pr-note">{status.trust.kind === "serverUntrusted" ? t("conn-rollback-body") : `${t("conn-identity-body")} ${t("conn-identity-help")}`}</p>
        </div>
      ) : null}
      {steps === undefined ? (
        <p class="pr-note">{error ?? t("setup-checking")}</p>
      ) : (
        <ol class="pr-diag">
          {steps.map((s) => (
            <li key={s.step}>
              <span class={s.outcome === "ok" ? "pr-diag__ok" : s.outcome === "failed" ? "pr-diag__bad" : "pr-diag__skip"}>
                <Icon name={s.outcome === "ok" ? "check" : s.outcome === "failed" ? "warning" : "dots-three"} />
              </span>
              <span>
                <strong>{t(s.step)}</strong>
                <br />
                <span class="pr-secondary">{s.outcome === "ok" ? (s.step === "diag-step-vault" ? t("diag-vault-current") : t("diag-ok")) : s.outcome === "skipped" ? t("diag-skipped") : errorText(t, s.error)}</span>
              </span>
            </li>
          ))}
        </ol>
      )}
      <p class="pr-note pr-actions">{t("diag-more")}</p>
    </div>
  );
}
