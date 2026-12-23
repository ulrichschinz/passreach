// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { Concerns } from "../shared/protocol";
import { l10n } from "./boot";
import { formatDate } from "./state";
import { useAppText } from "./texts";

/** Another device changed the master password, alone or with new keys, and nobody has entered the one that counts now here yet (ADR 0805, 0808). `full`: with what to do. */
export function PasswordNotice({ by, full = false, onOpen }: { by: NonNullable<Concerns["passwordBy"]>; full?: boolean; onOpen: () => void }) {
  const t = useAppText();
  return (
    <p class="pr-note" role="status" data-concern="password">
      {t(by.keys ? "passwd-renewed-by" : "passwd-changed-by", { name: by.name, date: formatDate(l10n.locale, by.time) })}{" "}
      {full ? `${t(by.keys ? "passwd-renewed-help" : "passwd-changed-help", { name: by.name })} ` : null}
      <button type="button" class="pr-link" onClick={onOpen}>
        {t("passwd-changed-action")}
      </button>
    </p>
  );
}
