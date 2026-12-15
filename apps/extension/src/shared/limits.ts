// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Time limits that bound a security window, in ms. They are deliberately not
// design tokens (design/tokens.json): a design change must never move them.
// design/check-ui-values.mjs lists each one by file and name in its
// EXCEPTIONS ("security limit, not a design value"). Change a value only
// together with the spec it cites.

/** The background holds a captured login at most 5 minutes, then drops it and its badge (07 §4.3, 08 §6). */
export const CAPTURE_MS = 5 * 60 * 1000;

/** A multi-step login carries the chosen item for this tab for 2 minutes (07 §4.2). */
export const CARRY_MS = 2 * 60 * 1000;

/** A passkey ceremony waits for the user's choice at most 5 minutes, WebAuthn's usual timeout (E-09). */
export const CEREMONY_MS = 5 * 60 * 1000;

/** The key hold's guard tick: keeps the background alive and checks the idle lock every 20 s (08 §10, spec/protocol.md §11.2–§11.5). */
export const HOLD_TICK_MS = 20 * 1000;
