// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The Fluent sources read from i18n/ for unit tests (the bundle inlines
// them with Vite, which the unit tests do not run).

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Sources } from "../../src/i18n/core";

export { createLocalizer } from "../../src/i18n/core";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../../../i18n");
const read = (lang: string) =>
  readdirSync(join(root, lang))
    .filter((f) => f.endsWith(".ftl"))
    .sort()
    .map((f) => readFileSync(join(root, lang, f), "utf8"));

export const SOURCES_FOR_TEST: Sources = { en: read("en"), de: read("de") };
