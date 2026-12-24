// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// "Join with a pairing code", the side of the new device (08 §7.1): the
// link a signed-in device shows, then the safety number, which must be the
// same on both. The link names the server, so the browser is asked for
// access to it here as for an invitation or a kit (ADR 0822).

import { useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { PairingSession } from "../shared/core";
import { askOrigins, linkOrigins } from "../shared/origins";
import { Button, InputField } from "../ui";
import { l10n } from "../app/boot";
import { failureKind, failureText } from "../app/state";
import { useAppText } from "../app/texts";

export function Join({ demo, link: given, onDone, onBack }: { demo: boolean; link: string; onDone: () => void; onBack: () => void }) {
  const t = useAppText();
  const [link, setLink] = useState(given);
  const [session, setSession] = useState<PairingSession | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const start = () => {
    if (busy) return;
    setError(undefined);
    if (link.trim() === "") {
      setError(t("setup-pair-link-empty"));
      return;
    }
    setBusy(true);
    // The permission prompt must come straight from the click (user gesture).
    const asked = demo ? Promise.resolve(true) : askOrigins(linkOrigins(link));
    void asked
      .then(async (granted) => {
        if (granted) setSession(await request("setup.pair", { link: link.trim() }));
        else setError(t("signin-permission"));
      })
      .catch((e: unknown) => {
        setError(failureKind(e) === "invalidInput" ? t("setup-server-link-unusable") : failureText(l10n, e));
      })
      .finally(() => {
        setBusy(false);
      });
  };

  const answer = async (matches: boolean) => {
    if (session === undefined || busy) return;
    setBusy(true);
    try {
      await request("setup.confirmPair", { id: session.id, matches });
      setSession(undefined);
      if (matches) onDone();
    } catch (e) {
      setError(failureText(l10n, e));
      setSession(undefined);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <p class="pr-note">{t("setup-pair-intro")}</p>
      <InputField label={t("setup-pair-link")} value={link} mono onInput={setLink} error={error} autoFocus onEnter={start} />
      <div class="pr-actions">
        <Button variant={session === undefined ? "filled" : "ruled"} busy={busy} onClick={start}>
          {t("setup-pair-start")}
        </Button>
        <Button variant="quiet" onClick={onBack}>
          {t("setup-back")}
        </Button>
      </div>
      {session === undefined ? null : (
        <div class="pr-demo">
          <p>{t("setup-pair-compare")}</p>
          <p class="pr-mono" data-safety-number="">{session.safetyNumber}</p>
          <div class="pr-actions">
            <Button variant="filled" busy={busy} onClick={() => { void answer(true); }}>
              {t("device-pair-match")}
            </Button>
            <Button variant="quiet" onClick={() => { void answer(false); }}>
              {t("device-pair-mismatch")}
            </Button>
          </div>
        </div>
      )}
    </>
  );
}
