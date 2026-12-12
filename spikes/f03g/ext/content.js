// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Content script: reports whether it can read storage.session. The result
// goes into a DOM attribute that the runner reads.

(async () => {
  const api = globalThis.browser ?? globalThis.chrome;
  const out = { sessionApiPresent: Boolean(api?.storage?.session) };
  if (out.sessionApiPresent) {
    try {
      const all = await api.storage.session.get(null);
      out.readOk = true;
      out.keys = Object.keys(all);
      out.sawSlot = "slot" in all;
    } catch (e) {
      out.readOk = false;
      out.error = String(e?.message ?? e);
    }
  }
  document.documentElement.setAttribute("data-f03g", JSON.stringify(out));
})();
