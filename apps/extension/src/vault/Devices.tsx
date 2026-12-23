// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Devices (docs/09 §6.3, 07 §4.6): a card per device with platform, last
// seen and "dieses Gerät"; "Widerrufen" in vermilion asks whether the
// device was unlocked, shows every device that stays (SCR-15) and is
// confirmed by typing the device's name and the master password. The dialog shows the home seal like every confirmation.

import { useEffect, useId, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { Device, PairingOffer, PairingStatus, RotationProgress, StayChoice, StayDevice, StayPreview, WasUnlocked } from "../shared/core";
import { isDeviceName, type ShownRevokeOutcome } from "../shared/protocol";
import { Button, Dialog, Field, HomeSeal, InputField, Sigil } from "../ui";
import { l10n } from "../app/boot";
import { homeSealShape } from "../app/homeSeal";
import { PasswordDialog } from "../app/PasswordDialog";
import { failureKind, failureText, formatDate } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import type { Say } from "./Shell";
import { timer } from "../../../../design/dist/tokens";

const PLATFORM: Record<Device["platform"], AppTextId> = {
  chromium: "devices-platform-chromium",
  firefox: "devices-platform-firefox",
  cli: "devices-platform-cli",
  android: "devices-platform-android",
};

export function Devices({ say }: { say: Say }) {
  const t = useAppText();
  const [devices, setDevices] = useState<Device[] | undefined>(undefined);
  const [pairing, setPairing] = useState(false);
  const [renaming, setRenaming] = useState<Device | undefined>(undefined);
  const [revoking, setRevoking] = useState<Device | undefined>(undefined);
  /** What the revocation left to do (07 §4.6), shown until dismissed. */
  const [after, setAfter] = useState<{ name: string; outcome: ShownRevokeOutcome } | undefined>(undefined);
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
      {after === undefined ? null : (
        <AfterRevoke
          name={after.name}
          outcome={after.outcome}
          seal={seal}
          say={say}
          onDismiss={() => {
            setAfter(undefined);
          }}
        />
      )}
      <ul class="pr-devices">
        {devices.map((d) => (
          <li key={d.id} class="pr-card pr-device" {...(d.revoked ? { "data-revoked": "" } : {})}>
            <h2 class="pr-device__name">{d.name}</h2>
            <span class="pr-tag">{t(PLATFORM[d.platform])}</span>
            <p class="pr-device__meta">
              {d.thisDevice ? t("devices-this") : d.revoked ? t("devices-revoked") : d.lastSeen === undefined ? "" : t("devices-last-seen", { date: formatDate(l10n.locale, d.lastSeen) })}
            </p>
            {d.thisDevice && !d.revoked ? (
              <div>
                <Button
                  variant="ruled"
                  onClick={() => {
                    setRenaming(d);
                  }}
                >
                  {t("device-rename-title")}
                </Button>
              </div>
            ) : null}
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
      <div>
        <Button
          variant="ruled"
          onClick={() => {
            setPairing(true);
          }}
        >
          {t("device-pair-title")}
        </Button>
      </div>
      {pairing ? (
        <PairDialog
          onClose={() => {
            setPairing(false);
            setTick((n) => n + 1);
          }}
        />
      ) : null}
      {renaming === undefined ? null : (
        <RenameDialog
          device={renaming}
          onClose={() => {
            setRenaming(undefined);
          }}
          onDone={(name) => {
            say(t("device-renamed", { name }));
            setRenaming(undefined);
            setTick((x) => x + 1);
          }}
        />
      )}
      {revoking === undefined ? null : (
        <RevokeDialog
          device={revoking}
          seal={seal}
          onClose={() => {
            setRevoking(undefined);
          }}
          onDone={(outcome) => {
            setAfter({ name: revoking.name, outcome });
            setRevoking(undefined);
            setTick((x) => x + 1);
          }}
        />
      )}
    </div>
  );
}

/** Device names are compared as people type them: case and outer spaces do not count (critique 1, m9). */
export function sameName(typed: string, name: string, locale: string): boolean {
  return typed.trim().toLocaleLowerCase(locale) === name.trim().toLocaleLowerCase(locale);
}

/**
 * "Add a device", existing-device side (08 §7.1): shows the one-time link
 * for the new device, waits for it, then asks whether the safety numbers
 * match and for the master password before any key is handed over.
 */
function PairDialog({ onClose }: { onClose: () => void }) {
  const t = useAppText();
  const [offer, setOffer] = useState<PairingOffer | undefined>(undefined);
  const [status, setStatus] = useState<PairingStatus | undefined>(undefined);
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const peer = status?.peer ?? undefined;

  useEffect(() => {
    request("devices.startPairing", {}).then(setOffer, (e: unknown) => {
      setError(failureText(l10n, e));
    });
  }, []);
  useEffect(() => {
    if (offer === undefined || peer !== undefined) return;
    const poll = setInterval(() => {
      request("devices.pairingStatus", { id: offer.id }).then(setStatus, (e: unknown) => {
        setError(failureText(l10n, e));
      });
    }, timer.pairingPoll);
    return () => {
      clearInterval(poll);
    };
  }, [offer, peer]);

  const answer = async (matches: boolean) => {
    if (offer === undefined || busy || (matches && password === "")) return;
    setBusy(true);
    try {
      await request("devices.confirmPairing", { id: offer.id, matches, password });
      onClose();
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
      title={t("device-pair-title")}
      actions={
        <>
          {peer === undefined ? null : (
            <>
              <Button variant="ruled" busy={busy} aria-disabled={password === "" ? "true" : undefined} onClick={() => void answer(true)}>
                {t("device-pair-match")}
              </Button>
              <Button variant="ruled" tone="danger" onClick={() => void answer(false)}>
                {t("device-pair-mismatch")}
              </Button>
            </>
          )}
          <Button variant="quiet" onClick={onClose}>
            {t("common-cancel")}
          </Button>
        </>
      }
    >
      {offer === undefined ? null : peer === undefined ? (
        <>
          <p class="pr-note">{t("device-pair-body")}</p>
          <p class="pr-mono" data-pair-link="">
            {offer.link}
          </p>
          <p class="pr-note">{t("device-pair-waiting")}</p>
        </>
      ) : (
        <>
          <p class="pr-note">{t("device-pair-compare", { name: peer.name })}</p>
          <p class="pr-mono" data-safety-number="">
            {peer.safetyNumber}
          </p>
          <InputField label={t("lock-password-label")} type="password" value={password} onInput={setPassword} error={error} onEnter={() => void answer(true)} />
        </>
      )}
      {peer === undefined && error !== undefined ? <p class="pr-note">{error}</p> : null}
    </Dialog>
  );
}

/**
 * The devices that stay after a revocation or key rotation, each with the
 * date it was added and by whom (SCR-15). Devices with a doubt start without
 * a tick; this device always stays. `onChange` gets the choice, or
 * `undefined` while there is no list.
 */
export function StayList({ removing, onChange }: { removing: string | null; onChange: (choice: StayChoice | undefined) => void }) {
  const t = useAppText();
  const [preview, setPreview] = useState<StayPreview | undefined>(undefined);
  const [ticked, setTicked] = useState<readonly string[]>([]);
  const [error, setError] = useState<string | undefined>(undefined);
  const choose = (list: StayPreview, ids: readonly string[]) => {
    setTicked(ids);
    onChange({ headSeq: list.headSeq, remaining: [...ids] });
  };
  useEffect(() => {
    onChange(undefined);
    request("devices.stayPreview", { removing }).then(
      (p) => {
        setPreview(p);
        choose(
          p,
          p.devices.filter((d) => d.stays).map((d) => d.device.id),
        );
      },
      (e: unknown) => {
        setError(failureText(l10n, e));
      },
    );
  }, []);
  const origin = (d: StayDevice): string => {
    const date = formatDate(l10n.locale, d.addedAt);
    if (d.addedBy.kind === "device") return t("stay-by-device", { date, name: d.addedBy.name });
    return t(d.addedBy.kind === "firstDevice" ? "stay-by-first" : "stay-by-kit", { date });
  };
  if (preview === undefined) return <p class="pr-note">{error ?? t("common-loading")}</p>;
  return (
    <fieldset class="pr-fieldset" data-stay="">
      <legend>{t("stay-title")}</legend>
      <p class="pr-note">{t("stay-body")}</p>
      {preview.devices.map((d) => (
        <label key={d.device.id} class="pr-choice">
          <input
            type="checkbox"
            checked={ticked.includes(d.device.id)}
            disabled={d.device.thisDevice}
            onChange={() => {
              choose(preview, ticked.includes(d.device.id) ? ticked.filter((x) => x !== d.device.id) : [...ticked, d.device.id]);
            }}
          />
          <span>
            {d.device.name} ({d.device.thisDevice ? t("devices-this") : t(PLATFORM[d.device.platform])})
            <br />
            <span class="pr-secondary">
              {origin(d)}
              {d.doubt === undefined ? null : ` ${t(d.doubt === "addedBySuspect" ? "stay-doubt-added" : "stay-doubt-kit")}`}
            </span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

/** A new name for this device (SCR-10). Every device of the account shows it, so all must know the entry type. */
function RenameDialog({ device, onClose, onDone }: { device: Device; onClose: () => void; onDone: (name: string) => void }) {
  const t = useAppText();
  const [name, setName] = useState(device.name);
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  const rename = async () => {
    if (busy) return;
    if (!isDeviceName(name)) {
      setError(t("device-rename-invalid"));
      return;
    }
    setBusy(true);
    try {
      await request("devices.rename", { name: name.trim() });
      onDone(name.trim());
    } catch (e) {
      setError(failureText(l10n, e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={t("device-rename-title")}
      actions={
        <>
          <Button variant="ruled" busy={busy} onClick={() => void rename()}>
            {t("device-rename-title")}
          </Button>
          <Button variant="quiet" onClick={onClose}>
            {t("common-cancel")}
          </Button>
        </>
      }
    >
      <p class="pr-note">{t("device-rename-body")}</p>
      <InputField label={t("device-revoke-name-label")} value={name} onInput={setName} error={error} autoFocus onEnter={() => void rename()} />
    </Dialog>
  );
}

function RevokeDialog({ device, seal, onClose, onDone }: { device: Device; seal: string | undefined; onClose: () => void; onDone: (outcome: ShownRevokeOutcome) => void }) {
  const t = useAppText();
  const whyId = useId();
  const [name, setName] = useState("");
  const [was, setWas] = useState<WasUnlocked | undefined>(undefined);
  const [stay, setStay] = useState<StayChoice | undefined>(undefined);
  /** Counts up when the list of devices has to be loaded again. */
  const [round, setRound] = useState(0);
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const shape = seal === undefined ? undefined : homeSealShape(seal);
  const ready = sameName(name, device.name, l10n.locale) && was !== undefined && stay !== undefined && password !== "";

  const revoke = async () => {
    if (!ready || busy) return;
    setBusy(true);
    try {
      onDone(await request("devices.revoke", { id: device.id, wasUnlocked: was, stay, password }));
    } catch (e) {
      const open = failureKind(e) === "invalidState" ? await request("devices.rotation", {}).catch(() => null) : null;
      setError(open === null ? failureText(l10n, e) : t("stay-rotation-open"));
      setPassword("");
      // The list is out of date: show the current one. After a wrong password
      // the ticks stay as the user set them.
      if (failureKind(e) === "devicesChanged") setRound((n) => n + 1);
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
          <Button variant="ruled" tone="danger" busy={busy} aria-disabled={ready ? undefined : "true"} {...(ready ? {} : { "aria-describedby": whyId })} onClick={() => void revoke()}>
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
      <InputField label={t("device-revoke-name-label")} value={name} onInput={setName} autoFocus />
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
      {was === undefined ? null : (
        <p class="pr-note" data-variant={was === "no" ? "revoke-only" : "rotate"}>
          {t(was === "no" ? "device-revoke-only" : "device-revoke-rotates")}
        </p>
      )}
      <StayList key={round} removing={device.id} onChange={setStay} />
      <InputField label={t("lock-password-label")} type="password" value={password} onInput={setPassword} error={error} onEnter={() => void revoke()} />
      {/* Why "Widerrufen" does nothing yet (critique 1, m9). */}
      {ready ? null : (
        <p class="pr-note" id={whyId}>
          {t("device-revoke-question.missing")}
        </p>
      )}
    </Dialog>
  );
}

/**
 * After "Widerrufen" (07 §4.6, docs/02 residual risk 9): the rotation's
 * progress if one started, the logins whose passwords should change, most
 * important first, and, when a recovery code is still valid, the offer to
 * replace or remove it.
 */
function AfterRevoke({ name, outcome, seal, say, onDismiss }: { name: string; outcome: ShownRevokeOutcome; seal: string | undefined; say: (text: string) => void; onDismiss: () => void }) {
  const t = useAppText();
  const [rotation, setRotation] = useState<RotationProgress | null>(null);
  const [asking, setAsking] = useState<"create" | "remove" | undefined>(undefined);
  const [code, setCode] = useState<string | undefined>(undefined);
  const [codeDone, setCodeDone] = useState(false);

  useEffect(() => {
    if (!outcome.rotationStarted) return;
    let live = true;
    const poll = () => {
      request("devices.rotation", {}).then(
        (r) => {
          if (!live) return;
          setRotation(r);
          if (r !== null && r.done < r.total) window.setTimeout(poll, timer.rotationPoll);
        },
        () => undefined,
      );
    };
    poll();
    return () => {
      live = false;
    };
  }, []);

  const shape = seal === undefined ? undefined : homeSealShape(seal);
  return (
    <section class="pr-card pr-after" aria-labelledby="after-title" role="status">
      <h2 id="after-title" class="pr-after__title">
        {t("device-revoked", { name })}
      </h2>
      {outcome.rotationStarted ? (
        <p class="pr-note">
          {rotation === null ? t("device-revoked.rotation-start") : rotation.done < rotation.total ? t("device-revoked.rotation", { done: rotation.done, total: rotation.total }) : t("device-revoked.rotation-done", { total: rotation.total })}
        </p>
      ) : (
        <p class="pr-note">{t("device-revoked.keys-kept")}</p>
      )}
      {outcome.rotationStarted && rotation !== null && rotation.done >= rotation.total && !rotation.kitConfirmed ? (
        <p class="pr-note">
          <a class="pr-link" href="#settings">
            {t("rotate-kit-reminder")}
          </a>
        </p>
      ) : null}
      {outcome.rotationStarted && rotation !== null ? <progress class="pr-after__progress" max={rotation.total} value={rotation.done} aria-label={t("device-revoked.rotation", { done: rotation.done, total: rotation.total })} /> : null}
      {outcome.changePasswords.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("device-revoked.change")}</h3>
          <ol class="pr-health__items">
            {outcome.changePasswords.map((x) => (
              <li key={x.id}>
                <Sigil source={{ kind: "svg", svg: x.sigilSvg }} size="list" />
                <a class="pr-link" href={`#edit=${encodeURIComponent(x.id)}`}>
                  {x.name}
                </a>
              </li>
            ))}
          </ol>
        </>
      )}
      {outcome.offerNewRecoveryCode && !codeDone ? (
        <div class="pr-after__recovery">
          <h3 class="pr-heading">{t("device-revoked.recovery-title")}</h3>
          <p class="pr-note">{t("device-revoked.recovery-body")}</p>
          <div class="pr-actions">
            <Button variant="ruled" onClick={() => { setAsking("create"); }}>
              {t("device-revoked.recovery-new")}
            </Button>
            <Button variant="quiet" onClick={() => { setAsking("remove"); }}>
              {t("device-revoked.recovery-remove")}
            </Button>
          </div>
        </div>
      ) : null}
      {code === undefined ? null : (
        <div class="pr-after__recovery">
          <Field label={t("device-revoked.recovery-code")} value={code} secret mono />
          <p class="pr-note">{t("device-revoked.recovery-write")}</p>
        </div>
      )}
      <div class="pr-actions">
        <Button variant="quiet" onClick={onDismiss}>
          {t("dialog-close")}
        </Button>
      </div>
      {asking === undefined ? null : (
        <PasswordDialog
          title={asking === "create" ? t("device-revoked.recovery-new") : t("device-revoked.recovery-remove")}
          seal={shape === undefined ? undefined : <HomeSeal shape={shape} size="detail" drawn label={t("lock-home-seal-label")} />}
          onClose={() => {
            setAsking(undefined);
          }}
          onPassword={async (password) => {
            if (asking === "create") setCode(await request("recovery.create", { password }));
            else {
              await request("recovery.remove", { password });
              say(t("device-revoked.recovery-removed"));
            }
            setCodeDone(true);
            setAsking(undefined);
          }}
        />
      )}
    </section>
  );
}
