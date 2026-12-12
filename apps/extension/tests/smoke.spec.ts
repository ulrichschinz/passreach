// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "@playwright/test";

test("the built popup renders its heading", async ({ page }) => {
  await page.goto("/popup.html");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("PassReach");
});

// The texts come from i18n/*.ftl, bundled by Vite; no request may load them.
for (const [locale, lang, text] of [
  ["de-DE", "de", "Vorabversion ohne Funktion. Noch wird nichts gespeichert oder geschützt."],
  ["en-US", "en", "Pre-release build without any function. Nothing is stored or protected yet."],
  ["fr-FR", "en", "Pre-release build without any function. Nothing is stored or protected yet."],
] as const) {
  test.describe(`browser language ${locale}`, () => {
    test.use({ locale });

    test(`the popup speaks ${lang} from the bundled texts`, async ({ page }) => {
      const requests: string[] = [];
      page.on("request", (r) => requests.push(r.url()));
      await page.goto("/popup.html");
      await expect(page.locator("html")).toHaveAttribute("lang", lang);
      await expect(page.locator("main p")).toHaveText(text);
      expect(requests.filter((u) => u.endsWith(".ftl"))).toEqual([]);
    });
  });
}
