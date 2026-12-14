// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Devices (docs/09 §6.3, 07 §4.6): a card per device with platform, last
// seen and "dieses Gerät"; "Widerrufen" in vermilion asks whether the
// device was unlocked and is confirmed by typing the device's name and the
// master password. The dialog shows the home seal like every confirmation.

import { useEffect, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { Device, WasUnlocked } from "../shared/core";
import { Button, Dialog, HomeSeal, InputField } from "../ui";
import { l10n } from "../app/boot";
import { homeSealShape } from "../app/homeSeal";
import { failureText, formatDate } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import type { Say } from "./Shell";

const PLATFORM: Record<Device["platform"], AppTextId> = {
  chromium: "devices-platform-chromium",
  firefox: "devices-platform-firefox",
  cli: "devices-platform-cli",
  android: "devices-platform-android",
};

export function Devices({ say }: { say: Say }) {
  const t = useAppText();
  const [devices, setDevices] = useState<Device[] | undefined>(undefined);
  const [revoking, setRevoking] = useState<Device | undefined>(undefined);
  const [seal, setSeal] = useState<string | undefined>(undefined);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    request("devices.list", {}).then(
      (d) => {
        setDevices(d);
        document.body.dataset["ready"] = "devices";
      },
      (e: unknown) => {
        say(failureText(l10n, e));
      },
    );
    request("app.state", {}).then(
      (s) => {
        setSeal(s.homeSeal);
      },
      () => undefined,
    );
  }, [tick]);

  if (devices === undefined) return <p class="pr-vault__empty">{t("common-loading")}</p>;
  return (
    <div class="pr-page">
      <ul class="pr-devices">
        {devices.map((d) => (
          <li key={d.id} class="pr-card pr-device" {...(d.revoked ? { "data-revoked": "" } : {})}>
            <h2 class="pr-device__name">{d.name}</h2>
            <span class="pr-tag">{t(PLATFORM[d.platform])}</span>
            <p class="pr-device__meta">
              {d.thisDevice ? t("devices-this") : d.revoked ? t("devices-revoked") : d.lastSeen === undefined ? t("devices-not-seen") : t("devices-last-seen", { date: formatDate(l10n.locale, d.lastSeen) })}
            </p>
            {d.thisDevice || d.revoked ? null : (
              <div>
                <Button
                  variant="ruled"
                  tone="danger"
                  onClick={() => {
                    setRevoking(d);
                  }}
                >
                  {t("device-revoke-title")}
                </Button>
              </div>
            )}
          </li>
        ))}
      </ul>
      {revoking === undefined ? null : (
        <RevokeDialog
          device={revoking}
          seal={seal}
          onClose={() => {
            setRevoking(undefined);
          }}
          onDone={(text) => {
            setRevoking(undefined);
            say(text);
            setTick((x) => x + 1);
          }}
        />
      )}
    </div>
  );
}

function RevokeDialog({ device, seal, onClose, onDone }: { device: Device; seal: string | undefined; onClose: () => void; onDone: (text: string) => void }) {
  const t = useAppText();
  const [name, setName] = useState("");
  const [was, setWas] = useState<WasUnlocked | undefined>(undefined);
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const shape = seal === undefined ? undefined : homeSealShape(seal);
  const ready = name === device.name && was !== undefined && password !== "";

  const revoke = async () => {
    if (!ready || busy) return;
    setBusy(true);
    try {
      const outcome = await request("devices.revoke", { id: device.id, wasUnlocked: was, password });
      onDone(outcome.rotationStarted ? t("device-revoked-rotate", { name: device.name }) : t("device-revoked", { name: device.name }));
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
      title={t("device-revoke-title")}
      seal={shape === undefined ? undefined : <HomeSeal shape={shape} size="detail" drawn label={t("lock-home-seal-label")} />}
      actions={
        <>
          <Button variant="ruled" tone="danger" busy={busy} aria-disabled={ready ? undefined : "true"} onClick={() => void revoke()}>
            {t("device-revoke-confirm")}
          </Button>
          <Button variant="quiet" onClick={onClose}>
            {t("common-cancel")}
          </Button>
        </>
      }
    >
      <p class="pr-note">{t("device-revoke-body")}</p>
      <p class="pr-mono">{t("device-revoke-name", { name: device.name })}</p>
      <InputField label={t("device-revoke-name-label")} value={name} onInput={setName} />
      <fieldset class="pr-fieldset">
        <legend>{t("device-revoke-question")}</legend>
        {(["no", "yes", "unsure"] as const).map((w) => (
          <label key={w} class="pr-choice">
            <input
              type="radio"
              name="was-unlocked"
              checked={was === w}
              onChange={() => {
                setWas(w);
              }}
            />
            <span>{t(w === "no" ? "device-revoke-was-no" : w === "yes" ? "device-revoke-was-yes" : "device-revoke-was-unsure")}</span>
          </label>
        ))}
      </fieldset>
      <InputField label={t("device-revoke-password")} type="password" value={password} onInput={setPassword} error={error} onEnter={() => void revoke()} />
    </Dialog>
  );
}
