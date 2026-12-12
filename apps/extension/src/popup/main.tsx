// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { render } from "preact";
import { localizerFor } from "../i18n";

const l10n = localizerFor();
document.documentElement.lang = l10n.locale;

/** Placeholder popup; the real shell arrives with work package E-00. */
function Popup() {
  return (
    <main>
      <h1>PassReach</h1>
      <p>{l10n.format("popup-skeleton-note")}</p>
    </main>
  );
}

const root = document.getElementById("app");
if (root === null) {
  throw new Error("popup.html has no #app element");
}
render(<Popup />, root);
