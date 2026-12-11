// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "@playwright/test";

test("the built popup renders its heading", async ({ page }) => {
  await page.goto("/popup.html");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("PassReach");
});
