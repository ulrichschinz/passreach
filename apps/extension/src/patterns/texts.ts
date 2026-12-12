// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Texts of the pattern book: I-01's localizer over the real i18n/ sources
// (ADR 0446).

import { createLocalizer, SOURCES, type Locale, type Localizer } from "../i18n";

export function patternBookTexts(locale: Locale): Localizer {
  return createLocalizer(locale, SOURCES);
}
