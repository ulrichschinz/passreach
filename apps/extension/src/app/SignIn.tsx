// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Sign-in to an existing account on this device (E-01 sprint cut): server
// address, Account Secret Key (or the kit link from the emergency kit) and
// the master password. The background runs the kit login of 08 §7.2.
// Nothing typed here is stored by the page; the server address is stored
// by the background (no secret), the key and the password are not.

import { useEffect, useState } from "preact/hooks";
import { RequestFailed, request } from "../shared/channel";
import type { Status } from "../shared/core";
import { webext } from "../shared/webext";
import { Button, InputField } from "../ui";
import { l10n } from "./boot";
import { failureKind, failureText } from "./state";
import { useAppText } from "./texts";

/** The origin pattern of a server address for permissions.request, or undefined. */
function originPattern(url: string): string | undefined {
  try {
    const u = new URL(url.trim());
    return u.protocol === "https:" || u.protocol === "http:" ? `${u.protocol}//${u.hostname}/*` : undefined;
  } catch {
    return undefined;
  }
}

export function SignIn({ demo, onDone }: { demo: boolean; onDone: (status: Status) => void }) {
  const t = useAppText();
  const [server, setServer] = useState("");
  const [secret, setSecret] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void request("server.get", {}).then((u) => {
      if (u !== null) setServer((s) => (s === "" ? u : s));
    }, () => undefined);
  }, []);

  const submit = () => {
    if (busy) return;
    setError(undefined);
    const kitLink = secret.trim().startsWith("passreach:kit?");
    const pattern = originPattern(server);
    if (pattern === undefined && !kitLink) {
      setError(t("signin-server-invalid"));
      return;
    }
    setBusy(true);
    // The permission prompt must come straight from the click (user gesture).
    const api = webext();
    const asked: Promise<boolean> = demo || pattern === undefined || api?.permissions === undefined ? Promise.resolve(true) : api.permissions.request({ origins: [pattern] });
    void asked
      .then(async (granted) => {
        if (!granted) {
          setError(t("signin-permission"));
          return;
        }
        const status = await request("account.login", { serverUrl: server, secret, password });
        setPassword("");
        setSecret("");
        onDone(status);
      })
      .catch((e: unknown) => {
        if (e instanceof RequestFailed && e.failure.code === "invalid") setError(t("signin-server-invalid"));
        // The sprint real client needs the whole kit link (account id, server id, Genesis hash).
        else if (failureKind(e) === "invalidInput" && !kitLink) setError(t("signin-need-kit"));
        else setError(failureText(l10n, e));
      })
      .finally(() => {
        setBusy(false);
      });
  };

  return (
    <div class="pr-signin">
      <p class="pr-note">{t("signin-intro")}</p>
      <InputField label={t("signin-server")} value={server} mono onInput={setServer} autoFocus />
      <InputField label={t("signin-secret")} value={secret} type="password" note={t("signin-secret-note")} onInput={setSecret} />
      <InputField label={t("lock-password-label")} value={password} type="password" onInput={setPassword} error={error} onEnter={submit} />
      <div class="pr-actions">
        <Button variant="filled" busy={busy} onClick={submit}>
          {t("signin-submit")}
        </Button>
      </div>
    </div>
  );
}
