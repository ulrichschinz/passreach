// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Host permissions for the user's server. The manifest only lists them as
// optional (https://*/*, http://localhost/*, http://127.0.0.1/*); the page
// asks for exactly the server's origin(s) straight from the user's click,
// e.g. https://<machine>.<tailnet>.ts.net/* behind `tailscale serve`.

import { webext } from "./webext";

/** The origin pattern of one server address, or undefined if not allowed. */
export function originPattern(url: string): string | undefined {
  try {
    const u = new URL(url.trim());
    if (u.protocol === "https:" && u.hostname !== "") return `https://${u.hostname}/*`;
    // Plain http only to loopback (the manifest's CSP allows nothing else).
    if (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1")) return `http://${u.hostname}/*`;
    return undefined;
  } catch {
    return undefined;
  }
}

/** The origin patterns of the `u=` server list of a passreach: link (invite, kit, pair). */
export function linkOrigins(link: string): string[] {
  const m = /^passreach:(?:invite|kit|pair)\?u=([^&]*)/.exec(link.trim());
  if (m === null) return [];
  return serverOrigins(
    (m[1] ?? "").split(",").flatMap((enc) => {
      try {
        return [decodeURIComponent(enc)];
      } catch {
        return [];
      }
    }),
  );
}

/** The origin patterns of a list of server addresses. */
export function serverOrigins(urls: readonly string[]): string[] {
  return [...new Set(urls.map(originPattern).filter((p) => p !== undefined))];
}

/**
 * Asks the browser for the given origins. Must run straight from a click
 * (user gesture). Resolves true when granted, when there is nothing to ask
 * for or when there is no permissions API (tests, demo).
 */
export function askOrigins(origins: readonly string[]): Promise<boolean> {
  const api = webext();
  if (origins.length === 0 || api?.permissions === undefined) return Promise.resolve(true);
  return api.permissions.request({ origins: [...origins] });
}
