// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Texts of the pattern book: I-01's localizer over the real i18n/ sources,
// plus pending-{de,en}.ftl for the IDs I-01 does not have yet (ADR 0446).

import { createLocalizer, SOURCES, type Locale, type Localizer } from "../i18n";
import pendingDe from "./pending-de.ftl?raw";
import pendingEn from "./pending-en.ftl?raw";

export function patternBookTexts(locale: Locale): Localizer {
  return createLocalizer(locale, {
    de: [...SOURCES.de, pendingDe],
    en: [...SOURCES.en, pendingEn],
  });
}
