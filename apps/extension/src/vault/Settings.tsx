// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Settings (docs/09 §6.3): one long, searchable page with the sections
// Security · Filling · Appearance · Server · Data, no nested pages. In the
// fake build a last section holds the demo switches (ADR 0603).

import type { ComponentChildren, VNode } from "preact";
import { useEffect, useState } from "preact/hooks";
import { request } from "../shared/channel";
import { webext } from "../shared/webext";
import type { ExtMode } from "../shared/protocol";
import type { Settings, Status } from "../shared/core";
import type { DemoScenario } from "../shared/protocol";
import { Button, InputField } from "../ui";
import { l10n, setThemeChoice, themeChoice, type ThemeChoice } from "../app/boot";
import { failureText } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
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
  const [serverUrl, setServerUrl] = useState("");
  const [mode, setMode] = useState<ExtMode>("strict");

  useEffect(() => {
    void request("app.state", {}).then((a) => {
      setMode(a.mode ?? "strict");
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

  const sections: { title: AppTextId; body: VNode<{ label: string; words: readonly string[] }>[] }[] = [
    {
      title: "settings-security",
      body: [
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
            {(status.account?.serverFingerprint ?? []).map((g, i) => (
              <li key={`${g}-${String(i)}`}>{g}</li>
            ))}
          </ul>
        </Setting>,
      ],
    },
    {
      title: "settings-data",
      body: [
        <Setting key="data" label={t("settings-data")} words={[]} query={query}>
          <p class="pr-note">{t("settings-data-later")}</p>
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
