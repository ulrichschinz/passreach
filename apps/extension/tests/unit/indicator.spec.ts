// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// E-11: the Firefox sidebar icon follows the lock state like the button;
// Chromium (no sidebarAction) is unaffected.

import { expect, test } from "@playwright/test";
import { indicate } from "../../src/background/indicator";
import type { WebExt } from "../../src/shared/webext";

function fakeApi(withSidebar: boolean): { api: WebExt; sidebarIcons: Record<string, string>[]; buttonIcons: Record<string, string>[] } {
  const sidebarIcons: Record<string, string>[] = [];
  const buttonIcons: Record<string, string>[] = [];
  const ok = (): Promise<void> => Promise.resolve();
  const api = {
    action: {
      setIcon: (d: { path: Record<string, string> }) => {
        buttonIcons.push(d.path);
        return ok();
      },
      setBadgeBackgroundColor: ok,
      setBadgeText: ok,
    },
    ...(withSidebar
      ? {
          sidebarAction: {
            open: ok,
            setIcon: (d: { path: Record<string, string> }) => {
              sidebarIcons.push(d.path);
              return ok();
            },
          },
        }
      : {}),
  } as unknown as WebExt;
  return { api, sidebarIcons, buttonIcons };
}

test("Firefox: the sidebar icon switches with the lock", async () => {
  const f = fakeApi(true);
  await indicate(f.api, "unlocked", false);
  await indicate(f.api, "locked", false);
  expect(f.sidebarIcons.map((p) => p["16"])).toEqual(["icons/unlocked-16.png", "icons/locked-16.png"]);
  expect(f.sidebarIcons).toEqual(f.buttonIcons);
});

test("Chromium: without sidebarAction the button still switches", async () => {
  const f = fakeApi(false);
  await indicate(f.api, "unlocked", true);
  expect(f.buttonIcons.map((p) => p["16"])).toEqual(["icons/unlocked-16.png"]);
});
