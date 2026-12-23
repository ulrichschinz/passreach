// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// What the status alone does not tell: whether this device was removed, and
// whether another one changed the master password (ADR 0805, 0807).

import { useEffect, useState } from "preact/hooks";
import type { Status } from "../shared/core";
import { request } from "../shared/channel";
import type { Concerns } from "../shared/protocol";

const NONE: Concerns = { removed: false, passwordBy: null };

/** Asked again with every status the background sends. */
export function useConcerns(status: Status | undefined): Concerns {
  const [concerns, setConcerns] = useState<Concerns>(NONE);
  useEffect(() => {
    if (status?.lock !== "unlocked") {
      setConcerns(NONE);
      return;
    }
    let live = true;
    request("app.concerns", {}).then(
      (c) => {
        if (live) setConcerns(c);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [status]);
  return concerns;
}
