// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/**
 * The server fingerprint in four groups to compare. The real client gives
 * it as one string of 52 characters, the fake one as four groups.
 */
export function fingerprintGroups(parts: readonly string[]): string[] {
  const [one] = parts;
  if (parts.length !== 1 || one === undefined) return [...parts];
  const size = Math.max(1, Math.ceil(one.length / 4));
  return Array.from({ length: Math.ceil(one.length / size) }, (_, i) => one.slice(i * size, (i + 1) * size));
}
