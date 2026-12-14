// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The built pages served over HTTP, outside the extension: they have no
// background to talk to and must say so calmly, in the browser's language,
// from the texts bundled at build time. The pages inside the extension are
// tested in tests/ext/.

import { expect, test } from "@playwright/test";

for (const [locale, lang, text] of [
  ["de-DE", "de", "Das hat nicht geklappt. Versuche es noch einmal."],
  ["en-US", "en", "That did not work. Try again."],
  ["fr-FR", "en", "That did not work. Try again."],
] as const) {
  test.describe(`browser language ${locale}`, () => {
    test.use({ locale });

    for (const page of ["popup", "vault"] as const) {
      test(`the ${page} page speaks ${lang} from the bundled texts`, async ({ page: p }) => {
        const requests: string[] = [];
        p.on("request", (r) => requests.push(r.url()));
        await p.goto(`/${page}.html`);
        await expect(p.locator("html")).toHaveAttribute("lang", lang);
        await expect(p.getByRole("status")).toHaveText(text);
        expect(requests.filter((u) => u.endsWith(".ftl"))).toEqual([]);
      });
    }
  });
}
