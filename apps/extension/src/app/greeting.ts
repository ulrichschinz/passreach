// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { AppTextId } from "./texts";

/** The lock screen's greeting by the hour of the day (09 §6.1). */
export function greetingId(hour: number): AppTextId | "lock-greeting-evening" {
  if (hour >= 5 && hour < 11) return "lock-greeting-morning";
  if (hour >= 11 && hour < 18) return "lock-greeting-day";
  if (hour >= 18 && hour < 23) return "lock-greeting-evening";
  return "lock-greeting-night";
}
