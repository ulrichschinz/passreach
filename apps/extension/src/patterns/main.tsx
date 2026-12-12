// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Pattern book ("Musterbuch", work package D-01): a static page in the
// extension build that shows every building block in every state, both
// themes side by side or one at a time, at 100 % or 200 % text, with or
// without motion, in German or English. URL parameters (theme, text,
// motion, lang) select a state for the Playwright screenshots and axe.

import { render } from "preact";
import { useLayoutEffect, useMemo, useState } from "preact/hooks";
import type { ThemeName } from "../../../../design/dist/tokens";
import { Chip, MotionContext, Sigil, TextContext } from "../ui";
import { captions as c } from "./captions";
import { brandSigil } from "./fixtures";
import { Plates } from "./plates";
import { patternBookTexts } from "./texts";
import "./patterns.css";

type ThemeChoice = "both" | ThemeName | "system";

function param<T extends string>(name: string, allowed: readonly T[], fallback: T): T {
  const v = new URLSearchParams(window.location.search).get(name);
  return allowed.find((a) => a === v) ?? fallback;
}

function applyRoot(theme: ThemeChoice, text: string, lang: string) {
  const root = document.documentElement;
  root.style.fontSize = text === "200" ? "200%" : "";
  root.lang = lang;
  // One theme: the whole page follows it. Both or system: the page follows the system.
  if (theme === "nacht" || theme === "papier") root.dataset["theme"] = theme;
  else delete root.dataset["theme"];
}

function Book() {
  const [theme, setTheme] = useState<ThemeChoice>(() => param("theme", ["both", "nacht", "papier", "system"] as const, "both"));
  const [text, setText] = useState(() => param("text", ["100", "200"] as const, "100"));
  const [motion, setMotion] = useState(() => param("motion", ["system", "reduce"] as const, "system"));
  const [lang, setLang] = useState(() => param("lang", ["de", "en"] as const, "de"));
  const texts = useMemo(() => patternBookTexts(lang), [lang]);

  // Layout effect: the root attributes must be in place before the paint,
  // or the colour transitions visibly run from the system theme.
  useLayoutEffect(() => {
    applyRoot(theme, text, lang);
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
        ? [{ key: "system", theme: undefined, label: c.system }]
        : [{ key: theme, theme, label: theme === "nacht" ? "Nacht" : "Papier" }];

  const systemTheme: ThemeName = window.matchMedia("(prefers-color-scheme: light)").matches ? "papier" : "nacht";

  const group = <T extends string>(label: string, current: T, set: (v: T) => void, options: readonly (readonly [T, string])[]) => (
    <div class="pb-control" role="group" aria-label={label}>
      <span class="pb-control__label" aria-hidden="true">
        {label}
      </span>
      {options.map(([v, l]) => (
        <Chip key={v} pressed={current === v} onClick={() => { set(v); }}>
          {l}
        </Chip>
      ))}
    </div>
  );

  return (
    <TextContext.Provider value={texts}>
      <MotionContext.Provider value={motion}>
        <div class="pb" data-motion={motion === "reduce" ? "reduce" : undefined}>
          <header class="pb-masthead">
            <div class="pb-masthead__brand">
              <Sigil source={brandSigil} size="detail" />
              <div>
                <h1 class="pb-masthead__title pr-display">{c.title}</h1>
                <p class="pb-masthead__sub">{c.subtitle}</p>
              </div>
            </div>
            <div class="pb-controls">
              {group(c.theme, theme, setTheme, [
                ["both", c.both],
                ["nacht", "Nacht"],
                ["papier", "Papier"],
                ["system", c.system],
              ] as const)}
              {group(c.text, text, setText, [
                ["100", "100 %"],
                ["200", "200 %"],
              ] as const)}
              {group(c.motion, motion, setMotion, [
                ["system", c.system],
                ["reduce", c.reduced],
              ] as const)}
              {group(c.language, lang, setLang, [
                ["de", "Deutsch"],
                ["en", "English"],
              ] as const)}
            </div>
          </header>
          <main class={`pb-sheets pb-sheets--${String(sheets.length)}`}>
            {sheets.map((s) => (
              <div key={s.key} class="pb-sheet" data-theme={s.theme} data-sheet={s.key}>
                <h2 class="pb-sheet__title">{c.sheet(s.label)}</h2>
                <Plates theme={s.theme ?? systemTheme} />
              </div>
            ))}
          </main>
        </div>
      </MotionContext.Provider>
    </TextContext.Provider>
  );
}

applyRoot(
  param("theme", ["both", "nacht", "papier", "system"] as const, "both"),
  param("text", ["100", "200"] as const, "100"),
  param("lang", ["de", "en"] as const, "de"),
);

const root = document.getElementById("app");
if (root === null) {
  throw new Error("patterns.html has no #app element");
}
render(<Book />, root);
