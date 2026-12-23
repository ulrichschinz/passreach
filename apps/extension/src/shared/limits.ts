// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Time limits that bound a security window, in ms. They are deliberately not
// design tokens (design/tokens.json): a design change must never move them.
// design/check-ui-values.mjs lists each one by file and name in its
// EXCEPTIONS ("security limit, not a design value"). Change a value only
// together with the spec it cites.

/** The background holds a captured login at most 5 minutes, then drops it and its badge (07 §4.3, 08 §6). */
export const CAPTURE_MS = 5 * 60 * 1000;

/** At most so many submitted logins wait for an answer, over all sites and of one site (ADR 0781). */
export const HELD_MAX = 20;
export const HELD_PER_SITE = 5;

/** A multi-step login carries the chosen item for this tab for 2 minutes (07 §4.2). */
export const CARRY_MS = 2 * 60 * 1000;

/** A passkey ceremony waits for the user's choice at most 5 minutes, WebAuthn's usual timeout (E-09). */
export const CEREMONY_MS = 5 * 60 * 1000;

/** The key hold's guard tick: keeps the background alive and checks the idle lock every 20 s (08 §10, spec/protocol.md §11.2–§11.5). */
export const HOLD_TICK_MS = 20 * 1000;

/** More than 60 s since the last guard tick, on either clock, locks (spec/protocol.md §11.4). */
export const HOLD_GAP_MS = 60 * 1000;

/** The wall and the monotonic clock more than 10 s apart since the last tick lock (spec/protocol.md §11.4). */
export const HOLD_DRIFT_MS = 10 * 1000;

/** A page reports the user's activity at most every 5 s (ADR 0712). */
export const ACTIVITY_MS = 5 * 1000;
