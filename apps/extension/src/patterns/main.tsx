// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Pattern book ("Musterbuch", work package D-01): a static page in the
// extension build that shows every building block in every state, both
// themes side by side or one at a time, at 100 % or 200 % text, with or
// without motion. URL parameters (theme, text, motion, lang) select a state
// for the Playwright screenshots and the axe run.

import { render } from "preact";
import { useLayoutEffect, useState } from "preact/hooks";
import type { ThemeName } from "../../../../design/dist/tokens";
import { builtinLocalizer, Chip, LocalizerContext, MotionContext, Sigil } from "../ui";
import { brandSigil } from "./fixtures";
import { Plates } from "./plates";
import "./patterns.css";

type ThemeChoice = "both" | ThemeName | "system";

function param<T extends string>(name: string, allowed: readonly T[], fallback: T): T {
  const v = new URLSearchParams(window.location.search).get(name);
  return allowed.find((a) => a === v) ?? fallback;
}

function Book() {
  const [theme, setTheme] = useState<ThemeChoice>(() => param("theme", ["both", "nacht", "papier", "system"] as const, "both"));
  const [text, setText] = useState(() => param("text", ["100", "200"] as const, "100"));
  const [motion, setMotion] = useState(() => param("motion", ["system", "reduce"] as const, "system"));
  const [lang, setLang] = useState(() => param("lang", ["de", "en"] as const, "de"));

  // Layout effect: the root attributes must be in place before the first
  // paint, or the colour transitions run from the system theme.
  useLayoutEffect(() => {
    document.documentElement.style.fontSize = text === "200" ? "200%" : "";
    document.documentElement.lang = lang;
    // One theme: the whole page follows it. Both or system: the page follows the system.
    if (theme === "nacht" || theme === "papier") document.documentElement.dataset["theme"] = theme;
    else delete document.documentElement.dataset["theme"];
    const p = new URLSearchParams({ theme, text, motion, lang });
    window.history.replaceState(null, "", `?${p.toString()}`);
  }, [theme, text, motion, lang]);

  const sheets: { key: string; theme: ThemeName | undefined; label: string }[] =
    theme === "both"
      ? [
          { key: "nacht", theme: "nacht", label: "Nacht" },
          { key: "papier", theme: "papier", label: "Papier" },
        ]
      : theme === "system"
        ? [{ key: "system", theme: undefined, label: "System" }]
        : [{ key: theme, theme, label: theme === "nacht" ? "Nacht" : "Papier" }];

  const systemTheme: ThemeName = window.matchMedia("(prefers-color-scheme: light)").matches ? "papier" : "nacht";

  return (
    <LocalizerContext.Provider value={builtinLocalizer(lang)}>
      <MotionContext.Provider value={motion}>
        <div class="pb" data-motion={motion === "reduce" ? "reduce" : undefined}>
          <header class="pb-masthead">
            <div class="pb-masthead__brand">
              <Sigil source={brandSigil} size="detail" />
              <div>
                <h1 class="pb-masthead__title pr-display">Musterbuch</h1>
                <p class="pb-masthead__sub">Messing &amp; Tinte · die Bausteine der PassReach-Oberfläche (docs/09 §6)</p>
              </div>
            </div>
            <div class="pb-controls">
              <div class="pb-control" role="group" aria-label="Thema">
                <span class="pb-control__label" aria-hidden="true">
                  Thema
                </span>
                {(
                  [
                    ["both", "Beide"],
                    ["nacht", "Nacht"],
                    ["papier", "Papier"],
                    ["system", "System"],
                  ] as const
                ).map(([v, l]) => (
                  <Chip key={v} pressed={theme === v} onClick={() => { setTheme(v); }}>
                    {l}
                  </Chip>
                ))}
              </div>
              <div class="pb-control" role="group" aria-label="Schriftgröße">
                <span class="pb-control__label" aria-hidden="true">
                  Schrift
                </span>
                <Chip pressed={text === "100"} onClick={() => { setText("100"); }}>
                  100 %
                </Chip>
                <Chip pressed={text === "200"} onClick={() => { setText("200"); }}>
                  200 %
                </Chip>
              </div>
              <div class="pb-control" role="group" aria-label="Bewegung">
                <span class="pb-control__label" aria-hidden="true">
                  Bewegung
                </span>
                <Chip pressed={motion === "system"} onClick={() => { setMotion("system"); }}>
                  System
                </Chip>
                <Chip pressed={motion === "reduce"} onClick={() => { setMotion("reduce"); }}>
                  reduziert
                </Chip>
              </div>
              <div class="pb-control" role="group" aria-label="Sprache">
                <span class="pb-control__label" aria-hidden="true">
                  Sprache
                </span>
                <Chip pressed={lang === "de"} onClick={() => { setLang("de"); }}>
                  Deutsch
                </Chip>
                <Chip pressed={lang === "en"} onClick={() => { setLang("en"); }}>
                  English
                </Chip>
              </div>
            </div>
          </header>
          <main class={`pb-sheets pb-sheets--${String(sheets.length)}`}>
            {sheets.map((s) => (
              <div key={s.key} class="pb-sheet" data-theme={s.theme} data-sheet={s.key}>
                <h2 class="pb-sheet__title">{`Thema ${s.label}`}</h2>
                <Plates theme={s.theme ?? systemTheme} />
              </div>
            ))}
          </main>
        </div>
      </MotionContext.Provider>
    </LocalizerContext.Provider>
  );
}

const initialTheme = new URLSearchParams(window.location.search).get("theme");
if (initialTheme === "nacht" || initialTheme === "papier") document.documentElement.dataset["theme"] = initialTheme;

const root = document.getElementById("app");
if (root === null) {
  throw new Error("patterns.html has no #app element");
}
render(<Book />, root);
