// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// User texts for the components. The interface is the `format`/`tryFormat`
// part of I-01's Localizer (apps/extension/src/i18n, ADR 0423), and the
// message IDs are I-01's (`popup-*`, `lock-*`, `status-*`, `conn-*`). The
// product UI has no catalogue of its own (07 §3: one source for all
// clients): whoever renders the components provides I-01's localizer
// through TextContext. IDs that I-01 does not have yet are listed in
// PENDING_IDS, requested from I-01, and meanwhile supplied to the pattern
// book only by src/patterns/pending-{de,en}.ftl (ADR 0446).

import { createContext } from "preact";
import { useContext } from "preact/hooks";

import type { Args, Localizer } from "../i18n";

export type TextArgs = Args;
export type TextSource = Localizer;

/** IDs the components use that exist in I-01's .ftl files. */
export const I01_IDS = [
  "conn-identity-title",
  "lock-alt-passkey",
  "lock-alt-pin",
  "lock-attempts",
  "lock-greeting-evening",
  "lock-home-seal-label",
  "lock-password-label",
  "lock-title",
  "lock-unlock",
  "lock-unlocking",
  "lock-wrong",
  "popup-chip-codes",
  "popup-chip-generator",
  "popup-chip-new",
  "popup-copied",
  "popup-empty",
  "popup-empty-action",
  "popup-fill-anyway",
  "popup-hint-back",
  "popup-hint-code",
  "popup-hint-fill",
  "popup-hint-large",
  "popup-hint-password",
  "popup-hint-quick-view",
  "popup-hint-username",
  "popup-menu",
  "popup-menu-lock",
  "popup-menu-open-vault",
  "popup-menu-settings",
  "popup-never-for-site",
  "popup-no-results",
  "popup-not-now",
  "popup-related-note",
  "popup-result-count",
  "popup-save",
  "popup-save-question",
  "popup-search-label",
  "popup-search-placeholder",
  "popup-section-here",
  "popup-section-recent",
  "popup-section-related",
  "popup-seal-label",
  "popup-update",
  "popup-update-question",
  "popup-wrong-site",
  "status-connected",
  "status-locked",
  "status-offline",
  "status-open-diagnosis",
  "status-pending",
  "status-untrusted",
  "status-untrusted-action",
] as const;

/** IDs the components need that I-01 does not have yet (requested). */
export const PENDING_IDS = [
  "common-cancel",
  "device-revoke-body",
  "device-revoke-confirm",
  "device-revoke-name",
  "device-revoke-title",
  "dialog-close",
  "field-char-space",
  "field-copied",
  "field-copy",
  "field-hidden",
  "field-hide",
  "field-large",
  "field-large-label",
  "field-large-position",
  "field-password",
  "field-show",
  "field-username",
  "key-alt",
  "key-cmd",
  "key-ctrl",
  "key-enter",
  "key-esc",
  "key-shift",
  "lock-empty",
  "popup-confirm-related-body",
  "popup-confirm-related-title",
  "popup-confirm-unrelated-body",
  "popup-copied-other-site",
  "popup-fill",
  "popup-fill-remember",
  "popup-filled",
  "popup-filled-remembered",
  "popup-hint-check",
  "popup-hint-run",
  "popup-host-page",
  "popup-host-saved",
  "popup-keys",
  "popup-mode-command",
  "popup-mode-tag",
  "popup-never-confirmed",
  "popup-no-code",
  "popup-saved",
  "popup-select-first",
  "popup-updated",
  "status-untrusted-short",
  "totp-copy",
  "totp-label",
  "totp-remaining",
] as const;

export type TextId = (typeof I01_IDS)[number] | (typeof PENDING_IDS)[number];

/** Without a provider every text shows its ID, which is easy to spot. */
const missing: TextSource = {
  locale: "en",
  loadErrors: [],
  tryFormat: () => undefined,
  format: (id) => id,
};

export const TextContext = createContext<TextSource>(missing);

/** The formatter of the nearest TextContext, typed to the known IDs. */
export function useText(): (id: TextId, args?: TextArgs) => string {
  const source = useContext(TextContext);
  return (id, args) => source.format(id, args);
}

/** The locale of the nearest TextContext. */
export function useLocale(): string {
  return useContext(TextContext).locale;
}
