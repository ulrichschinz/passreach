// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The plates ("Tafeln") of the pattern book: every building block of
// docs/09 §6 in every state. Each plate shows at most one filled brass
// surface, like a real view (checked by tests/patterns.spec.ts).

import type { ComponentChildren } from "preact";
import { useId, useState } from "preact/hooks";
import { iconNames } from "../../../../design/icons/icons";
import { contrastPairs, sigilTiles, themes, type ThemeName } from "../../../../design/dist/tokens";
import {
  Button,
  Chip,
  Dialog,
  DialogPanel,
  EntryRow,
  Field,
  Icon,
  InputField,
  KeyHint,
  Menu,
  MotionContext,
  ReachLine,
  Sigil,
  StatusThread,
  Toast,
  TotpCode,
  useT,
} from "../ui";
import { brandSigil, demoCodes, demoPassword, sigils } from "./fixtures";
import { PopupSpecimen } from "./PopupSpecimen";

function Plate({ n, title, note, children }: { n: number; title: string; note?: string; children: ComponentChildren }) {
  const id = useId();
  return (
    <section class="pb-plate" aria-labelledby={id}>
      <header class="pb-plate__head">
        <span class="pb-plate__no pr-display" aria-hidden="true">
          {String(n).padStart(2, "0")}
        </span>
        <h2 class="pb-plate__title pr-display" id={id}>
          {title}
        </h2>
        {note === undefined ? null : <p class="pb-plate__note">{note}</p>}
      </header>
      <div class="pb-plate__body">{children}</div>
    </section>
  );
}

function Spec({ caption, children, wide = false }: { caption: string; children: ComponentChildren; wide?: boolean }) {
  return (
    <figure class={`pb-spec${wide ? " pb-spec--wide" : ""}`}>
      <div class="pb-spec__stage">{children}</div>
      <figcaption class="pb-spec__caption">{caption}</figcaption>
    </figure>
  );
}

function useCopyToast(): [string | null, () => void] {
  const t = useT();
  const [msg, setMsg] = useState<string | null>(null);
  return [
    msg,
    () => {
      setMsg(t("copied-toast"));
      window.setTimeout(() => {
        setMsg(null);
      }, 3000);
    },
  ];
}

const noop = () => undefined;

export function Plates({ theme }: { theme: ThemeName }) {
  const t = useT();
  const [toast, copied] = useCopyToast();
  const [modal, setModal] = useState(false);
  const [pw, setPw] = useState("falsches-passwort");
  const [deviceName, setDeviceName] = useState("");
  const [liveCode, setLiveCode] = useState(0);

  const colours = themes[theme];
  const ratio = (fg: string, bg: string) => contrastPairs[theme].find((p) => p.fg === fg && p.bg === bg)?.ratio;

  return (
    <>
      <Plate n={1} title="Popup" note="Alle Bausteine zusammen, 380 × 560. Pfeiltasten, Enter, Alt+P und Esc funktionieren.">
        <div class="pb-row">
          <Spec caption="verbunden, Auswahl auf dem ersten Treffer">
            <PopupSpecimen />
          </Spec>
          <Spec caption="leerer Zustand: nichts für diese Seite">
            <PopupSpecimen empty state={{ kind: "pending", count: 3 }} />
          </Spec>
        </div>
      </Plate>

      <Plate n={2} title="Farben" note="Tokens des Themas mit gemessenem Kontrast auf bg.canvas.">
        <div class="pb-swatches">
          {Object.entries(colours).map(([name, value]) => {
            const r = ratio(name, "bg.canvas");
            return (
              <div class="pb-swatch" key={name}>
                <span class="pb-swatch__chip" style={{ background: `var(--pr-${name.replace(/\./g, "-")})` }} />
                <span class="pb-swatch__name">{name}</span>
                <span class="pb-swatch__value">{value.startsWith("#") ? value : "rgba"}</span>
                {r === undefined ? null : <span class="pb-swatch__ratio">{`${r.toFixed(1)} : 1`}</span>}
              </div>
            );
          })}
        </div>
      </Plate>

      <Plate n={3} title="Schrift und Siegelkacheln">
        <div class="pb-type">
          <p class="pb-type__display pr-display">Guten Abend.</p>
          <p class="pb-type__ui">Atkinson Hyperlegible Next — Il1 O0 rn m. Ruhe vor Dichte.</p>
          <p class="pb-type__mono pr-mono">Atkinson Mono — Il1| O0o 5S 2Z 8B</p>
          <div class="pb-scale">
            {(["3xl", "2xl", "xl", "lg", "md", "sm", "xs"] as const).map((s) => (
              <span key={s} style={{ fontSize: `var(--pr-font-size-${s})` }}>
                {`${s} Tresor`}
              </span>
            ))}
          </div>
        </div>
        <div class="pb-tiles">
          {sigilTiles.map((_, i) => (
            <Sigil key={i} source={{ kind: "placeholder", tile: i }} size="row" />
          ))}
        </div>
        <div class="pb-icons">
          {iconNames.map((n) => (
            <span class="pb-icon" key={n}>
              <Icon name={n} />
              <span>{n}</span>
            </span>
          ))}
        </div>
      </Plate>

      <Plate n={4} title="Reichweite" note="Eine Zeile für Suche, #Tag und > Befehl. Leer: drei stille Chips.">
        <div class="pb-stack">
          <Spec caption="leer, mit Chips">
            <ReachLine value="" onInput={noop} listId="none" expanded={false} onChip={noop} />
          </Spec>
          <Spec caption="Suche">
            <ReachLine value="exam" onInput={noop} listId="none" expanded={false} />
          </Spec>
          <Spec caption="#Tag">
            <ReachLine value="#arbeit" onInput={noop} listId="none" expanded={false} />
          </Spec>
          <Spec caption="> Befehl">
            <ReachLine value="> generieren" onInput={noop} listId="none" expanded={false} />
          </Spec>
        </div>
      </Plate>

      <Plate n={5} title="Eintragszeile">
        <div class="pb-list" role="listbox" aria-label="Eintragszeilen">
          <EntryRow id={`${theme}-e1`} leading={<Sigil source={sigils.mail} size="row" />} title="Post am Markt" detail="anna.berg@post.example" />
          <EntryRow
            id={`${theme}-e2`}
            leading={<Sigil source={sigils.example} size="row" />}
            title="Example — Privat"
            detail="ausgewählt"
            selected
            hint={<KeyHint keys={["enter"]} label={t("action-fill")} />}
          />
          <EntryRow
            id={`${theme}-e3`}
            leading={<Sigil source={sigils.shop} size="row" />}
            title="Example Shop"
            related={{ page: "login.example.com", entry: "shop.example.com" }}
          />
          <EntryRow id={`${theme}-e4`} leading={<Sigil source={sigils.forge} size="list" />} title="Kompakt, Siegel 20" detail="Liste im Tresor" />
        </div>
        <p class="pb-sentence">
          <Icon name="warning" size="sm" />
          <span>{t("site-mismatch")}</span>
        </p>
      </Plate>

      <Plate n={6} title="Siegel" note="Platzhalter bis pr-sigil (D-02) fertig ist; die Komponente nimmt dessen SVG.">
        <div class="pb-row pb-row--center">
          <Sigil source={sigils.example} size="list" label="Siegel 20" />
          <Sigil source={sigils.example} size="row" label="Siegel 32" />
          <Sigil source={sigils.example} size="detail" label="Siegel 56" />
          <Sigil source={sigils.example} size="hero" label="Siegel 96" />
          <Sigil source={{ kind: "placeholder", tile: 5 }} size="detail" label="Platzhalter" />
          <Sigil source={{ kind: "placeholder", tile: 10, letters: "Ab" }} size="detail" label="eigenes Zeichen Ab" />
          <span class="pb-brand">
            <Sigil source={brandSigil} size="detail" />
            <span class="pb-brand__word pr-display">passreach</span>
          </span>
        </div>
      </Plate>

      <Plate n={7} title="Chip">
        <div class="pb-row">
          <Chip variant="quiet" icon="plus">
            {t("chip-new")}
          </Chip>
          <Chip variant="quiet" icon="dice-five">
            {t("chip-generator")}
          </Chip>
          <Chip variant="quiet" icon="clock-countdown">
            {t("chip-codes")}
          </Chip>
        </div>
        <div class="pb-row">
          <Chip pressed>Alle</Chip>
          <Chip pressed={false}>Favoriten</Chip>
          <Chip pressed={false} count={12}>
            Codes
          </Chip>
          <Chip pressed={false} icon="hash">
            arbeit
          </Chip>
          <span class="pb-force-focus-wrap">
            <Chip pressed={false}>Fokus</Chip>
          </span>
        </div>
      </Plate>

      <Plate n={8} title="Schaltfläche" note="Höchstens eine gefüllte Messingfläche pro Ansicht.">
        <div class="pb-row">
          <Button variant="filled" icon="lock-simple">
            {t("unlock")}
          </Button>
          <Button variant="outlined">{t("save-not-now")}</Button>
          <Button variant="quiet">{t("save-never")}</Button>
          <span class="pb-force-focus-wrap">
            <Button variant="outlined">Fokus</Button>
          </span>
        </div>
        <div class="pb-row">
          <Button variant="outlined" tone="danger">
            {t("revoke-confirm")}
          </Button>
          <Button variant="quiet" tone="danger">
            {t("revoke-confirm")}
          </Button>
          <Button variant="outlined" disabled>
            inaktiv
          </Button>
          <Button variant="quiet" icon="copy" iconOnly>
            {t("field-copy")}
          </Button>
          <Button variant="quiet" icon="eye" iconOnly>
            {t("field-show")}
          </Button>
        </div>
      </Plate>

      <Plate n={9} title="Feld" note="Geheimnisse sind verdeckt, bis man sie will. Kopieren gibt sichtbare Rückmeldung.">
        <div class="pb-stack">
          <Field label={t("username")} value="anna.berg@example.com" onCopy={copied} />
          <Field label={`${t("password")} — verdeckt`} value={demoPassword} secret onCopy={copied} actionsVisible />
          <Field label={`${t("password")} — gezeigt`} value={demoPassword} secret onCopy={copied} actionsVisible initiallyRevealed />
          <Field label={`${t("password")} — Großanzeige`} value={demoPassword} secret onCopy={copied} actionsVisible initiallyLarge />
          <Toast message={toast} inline />
        </div>
      </Plate>

      <Plate n={10} title="Docht" note="Restzeit als Messinglinie; letzte 5 s in Zinnober mit Zahl; ohne Bewegung als Zahl.">
        <div class="pb-stack">
          <Spec caption="läuft (echte Uhr); Klick auf den Knopf blättert um">
            <div class="pb-row pb-row--center">
              <TotpCode code={demoCodes[liveCode % demoCodes.length] ?? "000000"} onCopy={copied} />
              <Button
                variant="outlined"
                icon="arrows-clockwise"
                onClick={() => {
                  setLiveCode(liveCode + 1);
                }}
              >
                Neuer Code
              </Button>
            </div>
          </Spec>
          <Spec caption="noch 21 s">
            <TotpCode code="482913" remaining={21} />
          </Spec>
          <Spec caption="letzte 5 Sekunden">
            <TotpCode code="482913" remaining={3} />
          </Spec>
          <Spec caption="reduzierte Bewegung">
            <MotionContext.Provider value="reduce">
              <div data-motion="reduce">
                <TotpCode code="482913" remaining={21} />
              </div>
            </MotionContext.Provider>
          </Spec>
        </div>
      </Plate>

      <Plate n={11} title="Statusfaden">
        <div class="pb-stack pb-stack--threads">
          <StatusThread state={{ kind: "connected" }}>
            <KeyHint keys={["alt", "P"]} label={t("hint-password")} />
          </StatusThread>
          <StatusThread state={{ kind: "pending", count: 3 }} />
          <StatusThread state={{ kind: "offline" }} />
          <StatusThread state={{ kind: "untrusted" }} />
        </div>
      </Plate>

      <Plate n={12} title="Dialog">
        <div class="pr-dialog pb-dialog-inline">
          <DialogPanel
            title={t("revoke-title")}
            titleId={`${theme}-revoke`}
            actions={
              <>
                <Button variant="quiet">{t("cancel")}</Button>
                <Button variant="outlined" tone="danger" disabled={deviceName !== "Laptop Küche"}>
                  {t("revoke-confirm")}
                </Button>
              </>
            }
          >
            <p>{t("revoke-body")}</p>
            <InputField label={`${t("revoke-name")}: Laptop Küche`} value={deviceName} onInput={setDeviceName} />
          </DialogPanel>
        </div>
        <div class="pb-row">
          <Button
            variant="outlined"
            icon="lock-simple"
            onClick={() => {
              setModal(true);
            }}
          >
            Modalen Dialog öffnen
          </Button>
        </div>
        <Dialog
          open={modal}
          onClose={() => {
            setModal(false);
          }}
          title={t("vault-locked")}
          seal={<Sigil source={{ kind: "placeholder", tile: 1 }} size="detail" label="Heimsiegel (Platzhalter)" />}
          actions={
            <Button
              variant="filled"
              onClick={() => {
                setModal(false);
              }}
            >
              {t("unlock")}
            </Button>
          }
        >
          <InputField label={t("master-password")} value="" onInput={noop} type="password" autoFocus />
        </Dialog>
      </Plate>

      <Plate n={13} title="Toast und Tastenhinweis">
        <Toast message={t("copied-toast")} inline />
        <div class="pb-row">
          <KeyHint keys={["enter"]} label={t("action-fill")} />
          <KeyHint keys={["shift", "enter"]} label={t("action-quick-view")} />
          <KeyHint keys={["alt", "P"]} label={t("hint-password")} />
          <KeyHint keys={["alt", "U"]} label={t("hint-username")} />
          <KeyHint keys={["alt", "C"]} label={t("hint-code")} />
          <KeyHint keys={["alt", "G"]} label={t("hint-large")} />
          <KeyHint keys={["esc"]} label={t("action-back")} />
          <KeyHint keys={["mod", "S"]} label={t("save")} />
        </div>
      </Plate>

      <Plate n={14} title="Sperren und Fehler" note="Falsche Eingabe: kein Schütteln, ein ruhiger Satz und der Zähler.">
        <div class="pb-lock">
          <Sigil source={{ kind: "placeholder", tile: 1 }} size="hero" label="Heimsiegel (Platzhalter)" />
          <p class="pb-lock__greeting pr-display">{t("greeting-evening")}</p>
          <p class="pb-lock__state">{t("vault-locked")}</p>
          <div class="pb-lock__form">
            <InputField
              label={t("master-password")}
              value={pw}
              onInput={setPw}
              type="password"
              error={t("wrong-password")}
              note={t("attempts", { count: 2 })}
            />
            <Button variant="filled">{t("unlock")}</Button>
            <div class="pb-lock__alt">
              <Button variant="quiet">{t("unlock-pin")}</Button>
              <span aria-hidden="true">·</span>
              <Button variant="quiet">{t("unlock-passkey")}</Button>
            </div>
          </div>
        </div>
      </Plate>

      <Plate n={15} title="Schwebendes Menü" note="Die einzige Stelle mit Schatten.">
        <div class="pb-menu-stage">
          <Menu
            initiallyOpen
            items={[
              { id: "lock", label: t("menu-lock"), icon: "lock-simple" },
              { id: "settings", label: t("menu-settings"), icon: "gear-six" },
              { id: "vault", label: t("menu-open-vault"), icon: "vault" },
            ]}
          />
        </div>
      </Plate>
    </>
  );
}
