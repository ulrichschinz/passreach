// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The diagnosis behind the status thread (docs/09 §6.6): the steps a
// browser can observe (server reachable → secure connection → server
// identity → sign-in → state of the vault), each with a check or an
// explanation of what to do. The detailed diagnosis is `passreach doctor`.

import { useEffect, useState } from "preact/hooks";
import { request } from "../shared/channel";
import { askedToWait } from "../shared/busy";
import type { ClientError } from "../shared/core";
import { askOrigins, serverOrigins } from "../shared/origins";
import type { ShownStatus } from "../shared/protocol";
import { webext } from "../shared/webext";
import { groupSteps, reconcile, type Shown } from "../app/diag";
import { Button, Icon } from "../ui";
import { l10n } from "../app/boot";
import { failureText, wasRemoved } from "../app/state";
import { useAppText } from "../app/texts";
import { Restored } from "./Restored";

function errorText(t: ReturnType<typeof useAppText>, error: ClientError | undefined): string {
  if (askedToWait(error)) return `${t("conn-busy-title")} ${t("conn-busy-body")}`;
  switch (error?.kind) {
    case "offline":
      return `${t("conn-offline-title")} ${t("conn-offline-body")}`;
    case "serverIdentityMismatch":
      return `${t("conn-identity-body")} ${t("conn-identity-help")}`;
    case "serverUntrusted":
      return t(error.reason === "deviceRemoved" ? "removed-body" : "conn-rollback-body");
    case "grantRejected":
      return t("diag-grant-rejected");
    case "sessionExpired":
      return t("diag-login-expired");
    case "deviceRevoked":
      return t("diag-login-revoked");
    default:
      return t("common-error");
  }
}

/** The account's server addresses the browser does not let this extension reach: the permission was refused or taken back. */
function useBlocked(status: ShownStatus, demo: boolean): { origins: string[]; again: () => void } {
  const [origins, setOrigins] = useState<string[]>([]);
  const wanted = demo ? [] : serverOrigins(status.account?.serverUrls ?? []);
  const look = () => {
    const api = webext()?.permissions;
    if (api === undefined || wanted.length === 0) return;
    void api.contains({ origins: wanted }).then((has) => { setOrigins(has ? [] : wanted); }, () => undefined);
  };
  useEffect(look, [wanted.join(" "), status.connection]);
  return { origins, again: look };
}

export function Diagnosis({ status, demo }: { status: ShownStatus; demo: boolean }) {
  const t = useAppText();
  const [checked, setChecked] = useState<Shown[] | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  useEffect(() => {
    request("diag.check", {}).then(
      (r) => {
        setChecked(groupSteps(r));
        document.body.dataset["ready"] = "diagnosis";
      },
      (e: unknown) => {
        setError(failureText(l10n, e));
      },
    );
  }, [status.trust.kind, status.connection]);
  const blocked = useBlocked(status, demo);
  const steps = checked === undefined ? undefined : reconcile(checked, status);
  const word = (s: Shown): string => {
    if (s.step === "diag-step-vault" && (s.outcome === "ok" || s.outcome === "pending")) {
      if (status.trust.kind === "restoring") return t("diag-vault-restoring");
      if (status.trust.kind === "serverBehind") return t("diag-vault-behind");
    }
    if (s.outcome === "ok") return s.step === "diag-step-vault" ? t("diag-vault-current") : t("diag-ok");
    if (s.outcome === "pending") return t("diag-vault-pending", { count: s.pending ?? 0 });
    if (s.outcome === "skipped") return t("diag-skipped");
    return errorText(t, s.error);
  };
  return (
    <div class="pr-page">
      <Restored status={status} />
      {status.trust.kind === "serverIdentityMismatch" || (status.trust.kind === "serverUntrusted" && !wasRemoved(status)) ? (
        <div class="pr-card pr-diag__alert" role="alert">
          <p class="pr-diag__bad pr-diag__alert-title">
            <strong>{t("conn-identity-title")}</strong>
          </p>
          <p class="pr-note">{status.trust.kind === "serverUntrusted" ? t("conn-rollback-body") : `${t("conn-identity-body")} ${t("conn-identity-help")}`}</p>
        </div>
      ) : null}
      {blocked.origins.length === 0 ? null : (
        <div class="pr-card" data-server-blocked="">
          <p>{t("signin-permission")}</p>
          <div class="pr-actions">
            <Button
              variant="filled"
              onClick={() => {
                // Straight from the click: the browser asks only then.
                void askOrigins(blocked.origins)
                  .then((granted) => (granted ? request("sync.now", {}) : undefined))
                  .catch(() => undefined)
                  .finally(blocked.again);
              }}
            >
              {t("diag-allow")}
            </Button>
          </div>
        </div>
      )}
      {steps === undefined ? (
        <p class="pr-note">{error ?? t("common-loading")}</p>
      ) : (
        <ol class="pr-diag">
          {steps.map((s) => (
            <li key={s.step}>
              <span class={s.outcome === "ok" ? "pr-diag__ok" : s.outcome === "failed" ? "pr-diag__bad" : s.outcome === "pending" ? "pr-diag__pending" : "pr-diag__skip"}>
                <Icon name={s.outcome === "ok" ? "check" : s.outcome === "failed" ? "warning" : s.outcome === "pending" ? "clock-countdown" : "dots-three"} />
              </span>
              <span>
                <strong>{t(s.step)}</strong>
                <br />
                <span class="pr-secondary">{word(s)}</span>
              </span>
            </li>
          ))}
        </ol>
      )}
      <p class="pr-note pr-actions">{t("diag-more")}</p>
    </div>
  );
}
