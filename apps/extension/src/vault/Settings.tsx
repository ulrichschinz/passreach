// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Settings (docs/09 §6.3): one long, searchable page with the sections
// Security · Filling · Appearance · Server · Data, no nested pages. In the
// fake build a last section holds the demo switches (ADR 0603).

import type { ComponentChildren, VNode } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { request, RequestFailed } from "../shared/channel";
import { webext } from "../shared/webext";
import type { ExtMode } from "../shared/protocol";
import type { EmergencyKit, SecurityEvent, Settings, Status } from "../shared/core";
import { MAX_IMPORT_BYTES, type DemoScenario, type ImportKind, type ImportOutcome, type OpenRotation } from "../shared/protocol";
import { Button, Field, InputField } from "../ui";
import { l10n, languageChoice, setLanguageChoice, setThemeChoice, themeChoice, type LanguageChoice, type ThemeChoice } from "../app/boot";
import { failureKind, failureText } from "../app/state";
import { fingerprintGroups } from "../app/fingerprint";
import { useAppText, type AppTextId } from "../app/texts";
import { PasswordDialog } from "../app/PasswordDialog";
import { fromBase64, toBase64 } from "./Attachments";
import { StayList } from "./Devices";
import { kitDoubt, printKit, saveKit, type ShownKit } from "./kit";
import type { StayChoice } from "../shared/core";
import type { Say } from "./Shell";

const LOCK_MINUTES = [1, 5, 15, 30, 60] as const;
const CLIPBOARD_SECONDS = [10, 30, 60, 120] as const;

interface Props {
  status: Status;
  demo: boolean;
  say: Say;
}

/** Whether a setting with this label and these words matches the search. */
function matches(query: string, label: string, words: readonly string[]): boolean {
  const q = query.trim().toLocaleLowerCase(l10n.locale);
  return q === "" || [label, ...words].some((w) => w.toLocaleLowerCase(l10n.locale).includes(q));
}

function Setting({ label, children }: { label: string; words: readonly string[]; query: string; children: ComponentChildren }) {
  return (
    <div class="pr-setting" role="group" aria-label={label}>
      <span class="pr-setting__label">{label}</span>
      {children}
    </div>
  );
}

function Choices<T extends string | number>({ name, value, options, onChange }: { name: string; value: T; options: readonly { value: T; label: string }[]; onChange: (v: T) => void }) {
  return (
    <div class="pr-setting__options">
      {options.map((o) => (
        <label key={String(o.value)} class="pr-choice">
          <input
            type="radio"
            name={name}
            checked={o.value === value}
            onChange={() => {
              onChange(o.value);
            }}
          />
          <span>{o.label}</span>
        </label>
      ))}
    </div>
  );
}

export function SettingsPage({ status, demo, say }: Props) {
  const t = useAppText();
  const [settings, setSettings] = useState<Settings | undefined>(undefined);
  const [query, setQuery] = useState("");
  const [theme, setTheme] = useState<ThemeChoice>(themeChoice);
  const [language, setLanguage] = useState<LanguageChoice>(languageChoice);
  const [serverUrl, setServerUrl] = useState("");
  const [mode, setMode] = useState<ExtMode>("strict");
  const [passkeys, setPasskeys] = useState<"on" | "off">("off");
  /** The master password was changed because somebody may know the old one: new keys come next (ADR 0830). */
  const [renew, setRenew] = useState(false);

  useEffect(() => {
    void request("app.state", {}).then((a) => {
      setMode(a.mode ?? "strict");
    }, () => undefined);
    void request("passkeys.get", {}).then((p) => {
      setPasskeys(p.on && p.granted ? "on" : "off");
    }, () => undefined);
    void request("server.get", {}).then((u) => {
      setServerUrl(u ?? "");
    }, () => undefined);
    request("settings.get", {}).then(
      (s) => {
        setSettings(s);
        document.body.dataset["ready"] = "settings";
      },
      (e: unknown) => {
        say(failureText(l10n, e));
      },
    );
  }, []);

  if (settings === undefined) return <p class="pr-vault__empty">{t("common-loading")}</p>;

  const save = async (next: Settings) => {
    try {
      setSettings(await request("settings.set", { settings: next }));
      say(t("settings-saved"));
    } catch (e) {
      say(failureText(l10n, e));
    }
  };
  const demoSwitch = async (run: () => Promise<unknown>) => {
    try {
      await run();
    } catch (e) {
      say(failureText(l10n, e));
    }
  };

  // Account and device IDs are not secret: a plain clipboard copy is enough.
  const copyId = (v: string) => {
    void navigator.clipboard.writeText(v).catch(() => {
      say(t("common-error"));
    });
  };
  const sections: { title: AppTextId; body: VNode<{ label: string; words: readonly string[] }>[] }[] = [
    {
      title: "settings-security",
      body: [
        <Setting key="passwd" label={t("passwd-title")} words={[t("settings-security"), t("passwd-change")]} query={query}>
          <ChangePassword
            say={say}
            onKnown={() => {
              // The search could hide the next step.
              setQuery("");
              setRenew(true);
            }}
          />
        </Setting>,
        <Setting key="kit" label={t("kit-title")} words={[t("settings-security"), t("setup-kit-print"), t("setup-kit-secret")]} query={query}>
          <KitSetting say={say} />
        </Setting>,
        <Setting key="rotate" label={t("rotate-title")} words={[t("settings-security"), t("rotate-start"), t("kit-title")]} query={query}>
          <RotateSetting
            say={say}
            renew={renew}
            onRenew={() => {
              setRenew(false);
            }}
          />
        </Setting>,
        <Setting key="recovery" label={t("recovery-title")} words={[t("settings-security"), t("recovery-forgot")]} query={query}>
          <RecoveryCode say={say} />
        </Setting>,
        <Setting key="seclog" label={t("seclog-title")} words={[t("settings-security"), t("seclog-DeviceAdded"), t("seclog-DeviceRevoked"), t("seclog-EmergencyKitShown")]} query={query}>
          <SecurityLog />
        </Setting>,
        <Setting key="lock" label={t("settings-lock-after")} words={[t("settings-security")]} query={query}>
          <Choices
            name="lock"
            value={Math.round(settings.lockTimeoutSecs / 60)}
            options={LOCK_MINUTES.map((m) => ({ value: m, label: t("settings-minutes", { count: m }) }))}
            onChange={(m) => void save({ ...settings, lockTimeoutSecs: m * 60 })}
          />
        </Setting>,
        <Setting key="then" label={t("settings-then")} words={[t("settings-security"), t("settings-then-lock"), t("settings-then-password")]} query={query}>
          <Choices
            name="then"
            value={settings.timeoutAction}
            options={[
              { value: "lock", label: t("settings-then-lock") },
              { value: "lockRequirePassword", label: t("settings-then-password") },
            ]}
            onChange={(v) => void save({ ...settings, timeoutAction: v })}
          />
        </Setting>,
        <Setting key="clip" label={t("settings-clipboard")} words={[t("settings-security")]} query={query}>
          <Choices
            name="clipboard"
            value={settings.clipboardClearSecs}
            options={CLIPBOARD_SECONDS.map((s) => ({ value: s, label: t("settings-seconds", { count: s }) }))}
            onChange={(s) => void save({ ...settings, clipboardClearSecs: s })}
          />
        </Setting>,
      ],
    },
    {
      title: "settings-filling",
      body: [
        <Setting key="offer" label={t("settings-save-offer")} words={[t("settings-filling"), t("settings-save-offer-comfort"), t("settings-save-offer-strict")]} query={query}>
          <Choices<ExtMode>
            name="save-offer"
            value={mode}
            options={[
              { value: "comfort", label: t("settings-save-offer-comfort") },
              { value: "strict", label: t("settings-save-offer-strict") },
            ]}
            onChange={(v) => {
              // The permission prompt must come straight from the click (user gesture).
              const api = webext();
              const asked: Promise<boolean> = v !== "comfort" || demo || api?.permissions === undefined ? Promise.resolve(true) : api.permissions.request({ origins: ["https://*/*", "http://*/*"] });
              void asked.then(async (granted) => {
                if (!granted) {
                  say(t("settings-save-offer-denied"));
                  return;
                }
                await request("mode.set", { mode: v });
                setMode(v);
              }, (e: unknown) => {
                say(failureText(l10n, e));
              });
            }}
          />
        </Setting>,
        <Setting key="passkeys" label={t("settings-passkeys")} words={[t("settings-filling"), t("settings-passkeys-on"), t("settings-passkeys-off")]} query={query}>
          <Choices<"on" | "off">
            name="passkeys"
            value={passkeys}
            options={[
              { value: "on", label: t("settings-passkeys-on") },
              { value: "off", label: t("settings-passkeys-off") },
            ]}
            onChange={(v) => {
              // The permission prompt must come straight from the click (user gesture).
              const api = webext();
              const asked: Promise<boolean> = v !== "on" || demo || api?.permissions === undefined ? Promise.resolve(true) : api.permissions.request({ origins: ["https://*/*"] });
              void asked.then(async (granted) => {
                if (!granted) {
                  say(t("settings-passkeys-denied"));
                  return;
                }
                const r = await request("passkeys.set", { on: v === "on" });
                setPasskeys(r.on && (r.granted || demo) ? "on" : "off");
              }, (e: unknown) => {
                say(failureText(l10n, e));
              });
            }}
          />
        </Setting>,
        <Setting key="never" label={t("settings-never-save")} words={[t("settings-filling"), ...settings.neverSaveHosts]} query={query}>
          {settings.neverSaveHosts.length === 0 ? (
            <p class="pr-note">{t("settings-none")}</p>
          ) : (
            <ul class="pr-item__list">
              {settings.neverSaveHosts.map((h) => (
                <li key={h} class="pr-mono">
                  {h}
                </li>
              ))}
            </ul>
          )}
          <p class="pr-note">{t("settings-until-restart")}</p>
        </Setting>,
        <Setting key="eq" label={t("settings-equivalent")} words={[t("settings-filling"), ...settings.equivalentDomains.flat()]} query={query}>
          {settings.equivalentDomains.length === 0 ? (
            <p class="pr-note">{t("settings-none")}</p>
          ) : (
            <ul class="pr-item__list">
              {settings.equivalentDomains.map((g) => (
                <li key={g.join(",")} class="pr-mono">
                  {g.join(" · ")}
                </li>
              ))}
            </ul>
          )}
          <p class="pr-note">{t("settings-until-restart")}</p>
        </Setting>,
      ],
    },
    {
      title: "settings-appearance",
      body: [
        <Setting key="theme" label={t("settings-theme")} words={[t("settings-appearance"), t("settings-theme-nacht"), t("settings-theme-papier")]} query={query}>
          <Choices
            name="theme"
            value={theme}
            options={[
              { value: "system", label: t("settings-theme-system") },
              { value: "nacht", label: t("settings-theme-nacht") },
              { value: "papier", label: t("settings-theme-papier") },
            ]}
            onChange={(v) => {
              setTheme(v);
              setThemeChoice(v);
            }}
          />
        </Setting>,
        <Setting key="language" label={t("settings-language")} words={[t("settings-appearance"), "Deutsch", "English"]} query={query}>
          <Choices
            name="language"
            value={language}
            options={[
              { value: "system", label: t("settings-language-system") },
              { value: "de", label: "Deutsch" },
              { value: "en", label: "English" },
            ]}
            onChange={(v) => {
              setLanguage(v);
              setLanguageChoice(v);
              window.location.reload();
            }}
          />
        </Setting>,
      ],
    },
    {
      title: "settings-account",
      body:
        status.account === undefined
          ? []
          : [
              <Setting key="account-id" label={t("settings-account-id")} words={[t("settings-account"), status.account.accountId]} query={query}>
                <Field label={t("settings-account-id")} value={status.account.accountId} mono onCopy={copyId} />
              </Setting>,
              <Setting key="device-id" label={t("settings-device-id")} words={[t("settings-account"), status.account.deviceId]} query={query}>
                <Field label={t("settings-device-id")} value={status.account.deviceId} mono onCopy={copyId} />
              </Setting>,
            ],
    },
    {
      title: "settings-server",
      body: [
        <Setting key="urls" label={t("settings-server-addresses")} words={[t("settings-server"), ...(status.account?.serverUrls ?? [])]} query={query}>
          <ul class="pr-item__list">
            {(status.account?.serverUrls ?? []).map((u) => (
              <li key={u} class="pr-mono">
                {u}
              </li>
            ))}
          </ul>
        </Setting>,
        <Setting key="signin" label={t("signin-server")} words={[t("settings-server"), serverUrl]} query={query}>
          <InputField label={t("signin-server")} value={serverUrl} mono onInput={setServerUrl} />
          <div class="pr-actions">
            <Button
              variant="ruled"
              onClick={() =>
                void request("server.set", { serverUrl }).then(
                  (u) => {
                    setServerUrl(u);
                    say(t("settings-server-saved"));
                  },
                  () => {
                    say(t("signin-server-invalid"));
                  },
                )
              }
            >
              {t("settings-server-save")}
            </Button>
          </div>
        </Setting>,
        <Setting key="fp" label={t("settings-server-fingerprint")} words={[t("settings-server")]} query={query}>
          <ul class="pr-fingerprint">
            {fingerprintGroups(status.account?.serverFingerprint ?? []).map((g, i) => (
              <li key={`${g}-${String(i)}`}>{g}</li>
            ))}
          </ul>
        </Setting>,
      ],
    },
    {
      title: "settings-data",
      body: [
        <Setting key="data" label={t("transfer-title")} words={[t("settings-data"), t("transfer-import"), t("transfer-export")]} query={query}>
          <Transfer say={say} />
        </Setting>,
      ],
    },
  ];
  if (demo) {
    const reset = (scenario: DemoScenario) => () => demoSwitch(() => request("demo.reset", { scenario, extraItems: 0 }));
    sections.push({
      title: "demo-title",
      body: [
        <Setting key="demo-title" label={t("demo-title")} words={[t("demo-title")]} query={query}>
          <p class="pr-note">{t("demo-note")}</p>
          <div class="pr-setting__options">
            <Button variant="ruled" onClick={() => void reset("locked")()}>
              {t("demo-scenario-locked")}
            </Button>
            <Button variant="ruled" onClick={() => void reset("unlocked")()}>
              {t("demo-scenario-unlocked")}
            </Button>
            <Button variant="ruled" onClick={() => void reset("noAccount")()}>
              {t("demo-scenario-no-account")}
            </Button>
          </div>
        </Setting>,
        <Setting key="demo-server" label={t("demo-server")} words={[t("demo-title")]} query={query}>
          <div class="pr-setting__options">
            <Button variant="ruled" onClick={() => void demoSwitch(() => request("demo.trust", { trust: { kind: "ok" } }))}>
              {t("demo-server-ok")}
            </Button>
            <Button variant="ruled" onClick={() => void demoSwitch(() => request("demo.trust", { trust: { kind: "serverUntrusted", reason: "rollback" } }))}>
              {t("demo-server-untrusted")}
            </Button>
            <Button variant="ruled" onClick={() => void demoSwitch(() => request("demo.trust", { trust: { kind: "serverIdentityMismatch" } }))}>
              {t("demo-server-other")}
            </Button>
          </div>
        </Setting>,
        <Setting key="demo-conn" label={t("demo-connection")} words={[t("demo-title")]} query={query}>
          <div class="pr-setting__options">
            <Button variant="ruled" onClick={() => void demoSwitch(() => request("demo.connection", { connection: "online" }))}>
              {t("status-connected")}
            </Button>
            <Button variant="ruled" onClick={() => void demoSwitch(() => request("demo.connection", { connection: "offline" }))}>
              {t("status-offline")}
            </Button>
          </div>
        </Setting>,
      ],
    });
  }

  // A section matches by its own title too; then all of it shows.
  const shown = sections
    .map((s) => ({ ...s, body: matches(query, t(s.title), []) ? s.body : s.body.filter((b) => matches(query, b.props.label, b.props.words)) }))
    .filter((s) => s.body.length > 0);
  return (
    <div class="pr-page">
      <InputField label={t("settings-search")} value={query} onInput={setQuery} />
      {shown.map((s) => (
        <section key={s.title} class="pr-settings__section" aria-labelledby={`s-${s.title}`}>
          <h2 class="pr-heading" id={`s-${s.title}`}>
            {t(s.title)}
          </h2>
          {s.body}
        </section>
      ))}
      {query.trim() !== "" && shown.length === 0 ? <p class="pr-note">{t("popup-no-results", { query: query.trim() })}</p> : null}
    </div>
  );
}

/** What the file picker offers per kind. */
const ACCEPT: Record<ImportKind, string> = { bitwarden: ".json,application/json", csv: ".csv,text/csv", passreach: ".prx" };

/** Report lines (titles and what happened, never a value). */
function Lines({ title, lines }: { title: string; lines: string[] }) {
  if (lines.length === 0) return null;
  return (
    <>
      <p>
        {title} ({lines.length})
      </p>
      <ul class="pr-item__list">
        {lines.map((line, i) => (
          <li key={i}>{line}</li>
        ))}
      </ul>
    </>
  );
}

/** Import (Bitwarden JSON, CSV, PRX1) and encrypted export (PRX1) through
 * the same core functions as the CLI (ADR 0745). The file goes to the core
 * byte for byte; only counts and report lines come back. */
function Transfer({ say }: { say: Say }) {
  const t = useAppText();
  const [kind, setKind] = useState<ImportKind>("bitwarden");
  const [file, setFile] = useState<File | undefined>(undefined);
  const [filePw, setFilePw] = useState("");
  const [busy, setBusy] = useState<"import" | "export" | undefined>(undefined);
  const [failed, setFailed] = useState<string | undefined>(undefined);
  const [outcome, setOutcome] = useState<ImportOutcome | undefined>(undefined);
  const [exported, setExported] = useState<{ items: number; leftOut: string[] } | undefined>(undefined);
  const [master, setMaster] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const top = useRef<HTMLDivElement>(null);
  // Opened by the setup's "Import": this part is far down the page.
  useEffect(() => {
    if (window.location.hash === "#import") top.current?.querySelector("input")?.focus();
  }, []);

  /** Why the file was refused, in words that say what to do. */
  const importFailure = (e: unknown): string => {
    const error = e instanceof RequestFailed ? e.failure.error : undefined;
    if (error?.kind === "wrongFilePassword") return t("transfer-wrong-password");
    if (error?.kind === "invalidInput") return t(error.argument === "password" ? "transfer-needs-password" : "transfer-unreadable");
    if (error?.kind === "unsupported" && kind === "bitwarden") return t("transfer-account-key");
    return failureText(l10n, e);
  };
  const runImport = async () => {
    if (file === undefined || busy !== undefined) return;
    setOutcome(undefined);
    setFailed(undefined);
    if (file.size > MAX_IMPORT_BYTES) {
      setFailed(t("transfer-too-large"));
      return;
    }
    setBusy("import");
    try {
      const data = toBase64(new Uint8Array(await file.arrayBuffer()));
      setOutcome(await request("transfer.import", { kind, data, password: kind === "csv" ? "" : filePw }));
      setFilePw("");
    } catch (e) {
      setFailed(importFailure(e));
    } finally {
      setBusy(undefined);
    }
  };
  const ready = master !== "" && pw.length >= 8;
  const runExport = async () => {
    if (!ready || busy !== undefined) return;
    if (pw !== pw2) {
      say(t("transfer-export-mismatch"));
      return;
    }
    setBusy("export");
    setExported(undefined);
    try {
      const { file: data, items, leftOut } = await request("transfer.export", { master, password: pw });
      const url = URL.createObjectURL(new Blob([fromBase64(data)], { type: "application/octet-stream" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `passreach-export-${new Date().toISOString().slice(0, 10)}.prx`;
      a.click();
      URL.revokeObjectURL(url);
      setMaster("");
      setPw("");
      setPw2("");
      setExported({ items, leftOut });
      say(t("transfer-exported"));
    } catch (e) {
      say(failureText(l10n, e));
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <div class="pr-transfer" ref={top}>
      <h3>{t("transfer-import")}</h3>
      <Choices
        name="transfer-kind"
        value={kind}
        options={[
          { value: "bitwarden", label: t("transfer-kind-bitwarden") },
          { value: "csv", label: t("transfer-kind-csv") },
          { value: "passreach", label: t("transfer-kind-passreach") },
        ]}
        onChange={setKind}
      />
      <label class="pr-input__label">
        {t("transfer-file")}
        <input type="file" accept={ACCEPT[kind]} onChange={(e) => {
            setFile(e.currentTarget.files?.[0]);
          }} />
      </label>
      {kind === "csv" ? null : (
        <InputField label={t(kind === "passreach" ? "transfer-file-password-passreach" : "transfer-file-password")} type="password" value={filePw} onInput={setFilePw} />
      )}
      <Button variant="ruled" busy={busy === "import"} aria-disabled={file === undefined ? "true" : undefined} onClick={() => void runImport()}>
        {t("transfer-import")}
      </Button>
      {busy === "import" ? <p class="pr-note" role="status">{t("transfer-importing")}</p> : null}
      {failed === undefined ? null : <p class="pr-note" role="alert">{failed}</p>}
      {outcome === undefined ? null : (
        <div role="status" class="pr-transfer__report">
          <p>
            {t("transfer-imported")}: {outcome.imported} / {outcome.total}
          </p>
          {outcome.duplicates === 0 ? null : (
            <p>
              {t("transfer-duplicates")}: {outcome.duplicates}
            </p>
          )}
          <Lines title={t("transfer-skipped")} lines={outcome.skipped} />
        </div>
      )}
      <h3>{t("transfer-export")}</h3>
      <p class="pr-note">{t("transfer-export-note")}</p>
      <InputField label={t("transfer-export-master")} type="password" value={master} onInput={setMaster} />
      <InputField label={t("transfer-export-password")} type="password" value={pw} onInput={setPw} />
      <InputField label={t("transfer-export-again")} type="password" value={pw2} onInput={setPw2} />
      <Button variant="ruled" busy={busy === "export"} aria-disabled={ready ? undefined : "true"} onClick={() => void runExport()}>
        {t("transfer-export")}
      </Button>
      {exported === undefined ? null : (
        <div role="status" class="pr-transfer__report">
          <p>
            {t("transfer-export-items")}: {exported.items}
          </p>
          <Lines title={t("transfer-left-out")} lines={exported.leftOut} />
        </div>
      )}
    </div>
  );
}

/** Recovery code (R-01): whether one is set up; create, replace or remove
 * it with the master password (ADR 0126). A new code is shown once. */
const SECLOG_SHOWN = 50;

/** E-04: the account's security events, newest first, with device names. */
function SecurityLog() {
  const t = useAppText();
  const [events, setEvents] = useState<SecurityEvent[] | undefined>(undefined);
  const [names, setNames] = useState<Map<string, string>>(new Map());
  const [failed, setFailed] = useState(false);
  const [all, setAll] = useState(false);
  useEffect(() => {
    request("account.securityLog", {}).then(setEvents, () => {
      setFailed(true);
    });
    request("devices.list", {}).then(
      (list) => {
        setNames(new Map(list.map((d) => [d.id, d.name])));
      },
      () => undefined,
    );
  }, []);
  if (failed) return <p class="pr-note">{t("common-error")}</p>;
  if (events === undefined) return <p class="pr-note">{t("common-loading")}</p>;
  if (events.length === 0) return <p class="pr-note">{t("seclog-empty")}</p>;
  const shown = all ? events : events.slice(0, SECLOG_SHOWN);
  return (
    <div class="pr-seclog">
      <ul class="pr-seclog__list">
        {shown.map((e, i) => (
          <li key={String(e.time) + "-" + String(i)} class="pr-seclog__entry">
            <time class="pr-seclog__time" dateTime={new Date(e.time * 1000).toISOString()}>
              {new Date(e.time * 1000).toLocaleString()}
            </time>{" "}
            <span class="pr-seclog__what">{t(`seclog-${e.kind}` as AppTextId)}</span>{" "}
            <span class="pr-note">{names.get(e.deviceId) ?? e.deviceId.slice(0, 8)}</span>
          </li>
        ))}
      </ul>
      {!all && events.length > SECLOG_SHOWN ? (
        <Button
          variant="ruled"
          onClick={() => {
            setAll(true);
          }}
        >
          {t("seclog-more", { count: events.length - SECLOG_SHOWN })}
        </Button>
      ) : null}
    </div>
  );
}

function RecoveryCode({ say }: { say: Say }) {
  const t = useAppText();
  const [has, setHas] = useState<boolean | undefined>(undefined);
  const [lost, setLost] = useState(false);
  const [asking, setAsking] = useState<"create" | "remove" | undefined>(undefined);
  const [code, setCode] = useState<string | undefined>(undefined);
  useEffect(() => {
    request("recovery.status", {}).then(setHas, () => {
      setHas(undefined);
    });
    request("recovery.lost", {}).then(setLost, () => {
      setLost(false);
    });
  }, []);
  return (
    <div class="pr-recovery">
      <p class="pr-note">{t("recovery-intro")}</p>
      {has === undefined ? null : <p class="pr-note">{has ? t("recovery-on") : lost && code === undefined ? t("recovery-lost") : t("recovery-off")}</p>}
      {code === undefined ? null : (
        <>
          <Field label={t("device-revoked.recovery-code")} value={code} secret mono />
          <p class="pr-note">{t("device-revoked.recovery-write")}</p>
        </>
      )}
      <div class="pr-setting__options">
        <Button
          variant="ruled"
          onClick={() => {
            setAsking("create");
          }}
        >
          {has === true ? t("recovery-replace") : t("recovery-create")}
        </Button>
        {has === true ? (
          <Button
            variant="quiet"
            onClick={() => {
              setAsking("remove");
            }}
          >
            {t("device-revoked.recovery-remove")}
          </Button>
        ) : null}
      </div>
      {has === true && asking === "create" ? <p class="pr-note">{t("recovery-replace-note")}</p> : null}
      {asking === undefined ? null : (
        <PasswordDialog
          title={asking === "create" ? (has === true ? t("recovery-replace") : t("recovery-create")) : t("device-revoked.recovery-remove")}
          seal={null}
          onClose={() => {
            setAsking(undefined);
          }}
          onPassword={async (password) => {
            if (asking === "create") {
              setCode(await request("recovery.create", { password }));
              setHas(true);
            } else {
              await request("recovery.remove", { password });
              setCode(undefined);
              setHas(false);
              say(t("device-revoked.recovery-removed"));
            }
            setAsking(undefined);
          }}
        />
      )}
    </div>
  );
}

/** Change the master password (`08` §5): current, new, new again. The
 * fields are cleared as soon as the request is sent. */
function ChangePassword({ say, onKnown }: { say: Say; onKnown: () => void }) {
  const t = useAppText();
  const [known, setKnown] = useState(false);
  const [open, setOpen] = useState(false);
  const [old, setOld] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const close = () => {
    setOld("");
    setPw("");
    setPw2("");
    setKnown(false);
    setError(undefined);
    setOpen(false);
  };
  const submit = async () => {
    if (pw.length < 8) {
      setError(t("passwd-too-short"));
      return;
    }
    if (pw !== pw2) {
      setError(t("recovery-mismatch"));
      return;
    }
    setBusy(true);
    try {
      await request(known ? "account.changeKnownPassword" : "account.changePassword", { old, new: pw });
      close();
      say(t("passwd-done"));
      if (known) onKnown();
    } catch (e) {
      setOld("");
      setError(failureKind(e) === "invalidState" ? t("passwd-unknown") : failureText(l10n, e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div class="pr-passwd">
      <p class="pr-note">{t("passwd-intro")}</p>
      {open ? (
        <>
          <InputField label={t("passwd-current")} type="password" value={old} onInput={setOld} autoFocus />
          <InputField label={t("passwd-new")} type="password" value={pw} onInput={setPw} />
          <InputField label={t("passwd-new-again")} type="password" value={pw2} onInput={setPw2} error={error} onEnter={() => void submit()} />
          <fieldset class="pr-fieldset">
            <legend>{t("passwd-known-question")}</legend>
            {[false, true].map((k) => (
              <label key={String(k)} class="pr-choice">
                <input
                  type="radio"
                  name="passwd-known"
                  checked={known === k}
                  onChange={() => {
                    setKnown(k);
                  }}
                />
                <span>{t(k ? "passwd-known-question.yes" : "passwd-known-question.no")}</span>
              </label>
            ))}
          </fieldset>
          {known ? <p class="pr-note">{t("passwd-known-question.note")}</p> : null}
          <div class="pr-setting__options">
            <Button variant="filled" busy={busy} onClick={() => void submit()}>
              {t("passwd-change")}
            </Button>
            <Button variant="quiet" onClick={close}>
              {t("recovery-back")}
            </Button>
          </div>
        </>
      ) : (
        <div class="pr-setting__options">
          <Button
            variant="ruled"
            onClick={() => {
              setOpen(true);
            }}
          >
            {t("passwd-change")}
          </Button>
        </div>
      )}
    </div>
  );
}

/** The kit as it is shown, with the time in the words of the user. */
function dated(kit: EmergencyKit & { checked: boolean; passwordSet?: number | undefined }): ShownKit {
  const { passwordSet, ...rest } = kit;
  if (passwordSet === undefined) return rest;
  const format = new Intl.DateTimeFormat(l10n.locale, { dateStyle: "medium", timeStyle: "short" });
  return { ...rest, passwordSet: format.format(new Date(passwordSet * 1000)) };
}

/** The emergency kit again (master password), to print or save. */
function KitSetting({ say }: { say: Say }) {
  const t = useAppText();
  const [asking, setAsking] = useState(false);
  const [kit, setKit] = useState<ShownKit | undefined>(undefined);
  const doubt = kit === undefined ? undefined : kitDoubt(kit, t);
  return (
    <div class="pr-kit">
      <p class="pr-note">{t("kit-intro")}</p>
      {kit === undefined ? (
        <div class="pr-setting__options">
          <Button
            variant="ruled"
            onClick={() => {
              setAsking(true);
            }}
          >
            {t("kit-show")}
          </Button>
        </div>
      ) : (
        <>
          <div class="pr-card">
            <Field label={t("setup-kit-account")} value={kit.accountId} mono />
            <Field label={t("setup-kit-secret")} value={kit.secretKey} secret mono />
            <Field label={t("settings-server")} value={kit.serverUrls.join(" · ")} mono />
          </div>
          {doubt === undefined ? null : <p class="pr-note">{doubt}</p>}
          <div class="pr-setting__options">
            <Button
              variant="ruled"
              onClick={() => {
                if (!printKit(kit, t)) say(t("common-error"));
              }}
            >
              {t("setup-kit-print")}
            </Button>
            <Button
              variant="ruled"
              onClick={() => {
                saveKit(kit, t);
                say(t("kit-saved"));
              }}
            >
              {t("setup-kit-save")}
            </Button>
            <Button
              variant="quiet"
              onClick={() => {
                setKit(undefined);
              }}
            >
              {t("kit-hide")}
            </Button>
          </div>
        </>
      )}
      {asking ? (
        <PasswordDialog
          title={t("kit-show")}
          seal={null}
          onClose={() => {
            setAsking(false);
          }}
          onPassword={async (password) => {
            setKit(dated(await request("account.kit", { password })));
            setAsking(false);
          }}
        />
      ) : null}
    </div>
  );
}

/**
 * Key rotation (R-02, `08` §4.8, `07` §4.6): rotate with the master
 * password, then the new emergency kit (print or save), then the user's
 * confirmation, which finishes the rotation. An open rotation (from here,
 * from a revocation or from another device) shows the reminder at once. If a
 * device was removed since it began, only a new one ends it (ADR 0809, 0817).
 */
function RotateSetting({ say, renew, onRenew }: { say: Say; renew: boolean; onRenew: () => void }) {
  const t = useAppText();
  const [open, setOpen] = useState<OpenRotation | null>(null);
  const [asking, setAsking] = useState<"rotate" | "kit" | null>(null);
  const [stay, setStay] = useState<StayChoice | undefined>(undefined);
  /** Counts up when the list of devices has to be loaded again. */
  const [round, setRound] = useState(0);
  const [kit, setKit] = useState<ShownKit | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  /** New keys were wanted with a password change and are not there yet (ADR 0830). */
  const [due, setDue] = useState(false);
  /** The dialog follows a password change. */
  const [next, setNext] = useState(false);
  useEffect(() => {
    request("devices.rotation", {}).then(setOpen, () => {
      setOpen(null);
    });
  }, []);
  useEffect(() => {
    request("account.newKeysDue", {}).then(setDue, () => undefined);
  }, [open, renew]);
  useEffect(() => {
    if (!renew) return;
    onRenew();
    setNext(true);
    setAsking("rotate");
  }, [renew]);
  const confirm = async () => {
    setBusy(true);
    try {
      await request("account.confirmRotationKit", {});
      setOpen(null);
      setKit(undefined);
      say(t("rotate-done"));
    } catch (e) {
      say(failureText(l10n, e));
    } finally {
      setBusy(false);
    }
  };
  const doubt = kit === undefined ? undefined : kitDoubt(kit, t);
  return (
    <div class="pr-kit">
      <p class="pr-note">{open === null ? t(due ? "rotate-due" : "rotate-intro") : open.outdated ? t("rotate-kit-outdated") : kit === undefined ? t("rotate-kit-reminder") : t("rotate-kit-new")}</p>
      {open !== null ? <p class="pr-note">{t("rotate-running", { done: open.done, total: open.total })}</p> : null}
      {kit !== undefined ? (
        <div class="pr-card">
          <Field label={t("setup-kit-account")} value={kit.accountId} mono />
          <Field label={t("setup-kit-secret")} value={kit.secretKey} secret mono />
          <Field label={t("settings-server")} value={kit.serverUrls.join(" · ")} mono />
        </div>
      ) : null}
      {doubt === undefined ? null : <p class="pr-note">{doubt}</p>}
      <div class="pr-setting__options">
        {open === null || open.outdated ? (
          <Button
            variant="ruled"
            onClick={() => {
              setAsking("rotate");
            }}
          >
            {t("rotate-start")}
          </Button>
        ) : kit === undefined ? (
          <Button
            variant="ruled"
            onClick={() => {
              setAsking("kit");
            }}
          >
            {t("kit-show")}
          </Button>
        ) : (
          <>
            <Button
              variant="ruled"
              onClick={() => {
                if (!printKit(kit, t)) say(t("common-error"));
              }}
            >
              {t("setup-kit-print")}
            </Button>
            <Button
              variant="ruled"
              onClick={() => {
                saveKit(kit, t);
                say(t("kit-saved"));
              }}
            >
              {t("setup-kit-save")}
            </Button>
            {kit.checked === false ? (
              <Button
                variant="filled"
                onClick={() => {
                  setAsking("kit");
                }}
              >
                {t("kit-show")}
              </Button>
            ) : (
              <Button variant="filled" busy={busy} onClick={() => void confirm()}>
                {t("rotate-kit-confirm")}
              </Button>
            )}
          </>
        )}
      </div>
      {asking !== null ? (
        <PasswordDialog
          title={asking === "rotate" ? t("rotate-start") : t("kit-show")}
          seal={null}
          {...(next && asking === "rotate" ? { note: t("passwd-known-question.next") } : {})}
          onClose={() => {
            setNext(false);
            setAsking(null);
          }}
          onPassword={async (password) => {
            if (asking === "rotate") {
              if (stay === undefined) return;
              try {
                setOpen({ ...(await request("account.rotate", { stay, password })), outdated: false });
              } catch (e) {
                // The list is out of date: show the current one. After a wrong password
                // the ticks stay as the user set them.
                if (failureKind(e) === "devicesChanged") setRound((n) => n + 1);
                throw e;
              }
            }
            setKit(dated(await request("account.kit", { password })));
            setNext(false);
            setAsking(null);
          }}
        >
          {asking === "rotate" ? <StayList key={round} removing={null} onChange={setStay} /> : null}
        </PasswordDialog>
      ) : null}
    </div>
  );
}
