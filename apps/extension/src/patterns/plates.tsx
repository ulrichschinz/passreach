// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The plates ("Tafeln") of the pattern book: every building block of
// docs/09 §6 in every state. Each view shows at most one filled brass
// surface (checked by tests/patterns.spec.ts).

import type { ComponentChildren } from "preact";
import { useId, useRef, useState } from "preact/hooks";
import { contrastPairs, sigilTiles, themes, type ThemeName } from "../../../../design/dist/tokens";
import { iconNames } from "../../../../design/icons/icons";
import {
  Button,
  Chip,
  Dialog,
  DialogPanel,
  EntryRow,
  Field,
  HomeSeal,
  hostForText,
  Icon,
  InputField,
  KeyHint,
  Menu,
  MotionContext,
  ReachLine,
  Sigil,
  Slip,
  StatusThread,
  timedNotice,
  TotpCode,
  useText,
  type Notice,
} from "../ui";
import { captions as c } from "./captions";
import { brandSigil, demoCodes, demoPassword, homeSeals, sigils } from "./fixtures";
import { PopupSpecimen } from "./PopupSpecimen";

function Plate({ n, plate, children }: { n: number; plate: readonly [string, string]; children: ComponentChildren }) {
  const id = useId();
  return (
    <section class="pb-plate" aria-labelledby={id}>
      <header class="pb-plate__head">
        <span class="pb-plate__no pr-display" aria-hidden="true">
          {String(n).padStart(2, "0")}
        </span>
        <h2 class="pb-plate__title pr-display" id={id}>
          {plate[0]}
        </h2>
        <p class="pb-plate__note">{plate[1]}</p>
      </header>
      <div class="pb-plate__body">{children}</div>
    </section>
  );
}

function Spec({ caption, children }: { caption: string; children: ComponentChildren }) {
  return (
    <figure class="pb-spec">
      <div class="pb-spec__stage">{children}</div>
      <figcaption class="pb-spec__caption">{caption}</figcaption>
    </figure>
  );
}

const noop = () => undefined;
const emptySeal = { strokeWidth: 6, strokes: [], marks: [] };

export function Plates({ theme }: { theme: ThemeName }) {
  const t = useText();
  const [notice, setNotice] = useState<Notice | null>(null);
  const noticeId = useRef(0);
  const copied = () => {
    noticeId.current += 1;
    setNotice(timedNotice(t("popup-copied"), "copied", noticeId.current));
  };
  const [modal, setModal] = useState(false);
  const [deviceName, setDeviceName] = useState("");
  const [liveCode, setLiveCode] = useState(0);
  const [sealDrawn, setSealDrawn] = useState(true);

  const colours = themes[theme];
  const ratio = (fg: string, bg: string) => contrastPairs[theme].find((p) => p.fg === fg && p.bg === bg)?.ratio;
  const seal = homeSeals[0] ?? emptySeal;

  return (
    <>
      <Plate n={1} plate={c.plates.popup}>
        <div class="pb-row pb-row--popups">
          <Spec caption={c.states.connected}>
            <PopupSpecimen />
          </Spec>
          <Spec caption={c.states.locked}>
            <PopupSpecimen mode="locked" />
          </Spec>
          <Spec caption={c.states.empty}>
            <PopupSpecimen mode="empty" state={{ kind: "pending", count: 3 }} />
          </Spec>
          <Spec caption={c.states.noResults}>
            <PopupSpecimen initialValue="zzzz" />
          </Spec>
          <Spec caption={c.states.unrelated}>
            <PopupSpecimen initialValue="pay" />
          </Spec>
          <Spec caption={c.states.confirmRelated}>
            <PopupSpecimen initialConfirm="shop" />
          </Spec>
          <Spec caption={c.states.confirmUnrelated}>
            <PopupSpecimen initialValue="pay" initialConfirm="paypal" />
          </Spec>
          <Spec caption={c.states.longStrings}>
            <PopupSpecimen entries="long" />
          </Spec>
          <Spec caption={c.states.save}>
            <PopupSpecimen mode="save" />
          </Spec>
          <Spec caption={c.states.update}>
            <PopupSpecimen mode="update" />
          </Spec>
          <Spec caption={c.states.offline}>
            <PopupSpecimen state={{ kind: "offline" }} />
          </Spec>
          <Spec caption={c.states.untrusted}>
            <PopupSpecimen state={{ kind: "untrusted" }} />
          </Spec>
          <Spec caption={c.states.longConfirm}>
            <PopupSpecimen entries="long" initialConfirm="amt59" />
          </Spec>
        </div>
      </Plate>

      <Plate n={2} plate={c.plates.colours}>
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
        <div class="pb-tiles" role="group" aria-label={c.states.tiles}>
          {sigilTiles.map((_, i) => (
            <span key={i} class="pb-tile" style={{ background: `var(--pr-sigil-tile-${String(i)})` }} />
          ))}
        </div>
      </Plate>

      <Plate n={3} plate={c.plates.type}>
        <div class="pb-type">
          <p class="pb-type__display pr-display">{t("lock-greeting-evening")}</p>
          <p class="pb-type__ui">Atkinson Hyperlegible Next — Il1 O0 rn m. Ruhe vor Dichte.</p>
          <p class="pb-type__mono pr-mono">Atkinson Mono — Il1| O0o 5S 2Z 8B paypa1.com</p>
          <div class="pb-scale">
            {(["3xl", "2xl", "xl", "lg", "md", "sm", "xs"] as const).map((s) => (
              <span key={s} style={{ fontSize: `var(--pr-font-size-${s})` }}>
                {`${s} Tresor`}
              </span>
            ))}
          </div>
        </div>
        <div class="pb-row pb-row--center">
          <Sigil source={sigils.example20} size="list" label="example.com, 20" />
          <Sigil source={sigils.example} size="row" label="example.com, 32" />
          <Sigil source={sigils.example} size="detail" label="example.com, 56" />
          <Sigil source={sigils.example} size="hero" label="example.com, 96" />
          <Sigil source={sigils.github} size="detail" label="github.com" />
          <Sigil source={sigils.bbc} size="detail" label="bbc.co.uk" />
          <Sigil source={sigils.app} size="detail" label="App com.example.app" />
          <Sigil source={sigils.item} size="detail" label="Eintrag ohne Adresse" />
          <Sigil source={sigils.override} size="detail" label={c.states.override} />
          <Sigil source={{ kind: "empty" }} size="detail" label={c.states.placeholder} />
          <span class="pb-brand">
            <Sigil source={brandSigil} size="detail" />
            <span class="pb-brand__word pr-display">passreach</span>
          </span>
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

      <Plate n={4} plate={c.plates.seal}>
        <div class="pb-row pb-row--center">
          {homeSeals.map((s, i) => (
            <HomeSeal key={i} shape={s} size="hero" drawn={sealDrawn} label={c.states.seal(i)} />
          ))}
        </div>
        <div class="pb-row">
          <Button
            variant="ruled"
            icon={sealDrawn ? "lock-simple" : "arrows-out-simple"}
            onClick={() => {
              setSealDrawn(!sealDrawn);
            }}
          >
            {sealDrawn ? c.states.fold : c.states.unfold}
          </Button>
        </div>
      </Plate>

      <Plate n={5} plate={c.plates.reach}>
        <div class="pb-stack pb-stack--narrow">
          <Spec caption={c.states.reachEmpty}>
            <ReachLine value="" onInput={noop} listId="none" expanded={false} onChip={noop} />
          </Spec>
          <Spec caption={c.states.search}>
            <ReachLine value="exam" onInput={noop} listId="none" expanded={false} />
          </Spec>
          <Spec caption={c.states.tag}>
            <ReachLine value="#arbeit" onInput={noop} listId="none" expanded={false} />
          </Spec>
          <Spec caption={c.states.command}>
            <ReachLine value="> generieren" onInput={noop} listId="none" expanded={false} />
          </Spec>
        </div>
      </Plate>

      <Plate n={6} plate={c.plates.entry}>
        <div class="pb-list" role="listbox" aria-label={c.states.rows}>
          <EntryRow id={`${theme}-e1`} leading={<Sigil source={sigils.wikipedia} size="row" />} title="Wikipedia" detail={c.states.rest} />
          <EntryRow
            id={`${theme}-e2`}
            leading={<Sigil source={sigils.example} size="row" />}
            title="Example — Privat"
            detail={c.states.selected}
            selected
            hint={<KeyHint keys={["enter"]} label={t("popup-hint-fill")} />}
          />
          <EntryRow
            id={`${theme}-e3`}
            leading={<Sigil source={sigils.example} size="row" />}
            title={`Example Shop — ${c.states.related}`}
            relation={{ kind: "related", page: "login.example.com", saved: "shop.example.com" }}
          />
          <EntryRow
            id={`${theme}-e4`}
            leading={<Sigil source={sigils.paypal} size="row" />}
            title={`PayPal — ${c.states.lookalike}`}
            relation={{ kind: "unrelated", page: "www.paypa1.com", saved: "www.paypal.com" }}
          />
          <EntryRow id={`${theme}-e5`} leading={<Sigil source={sigils.sparkasse20} size="list" />} title="Sparkasse" detail={c.states.compact} />
          <EntryRow
            id={`${theme}-e6`}
            leading={<Sigil source={sigils.buecher} size="row" />}
            title={`Bücherstube — ${c.states.idn}`}
            relation={{ kind: "unrelated", page: "login.example.com", saved: "xn--bcher-kva.example" }}
          />
          <EntryRow
            id={`${theme}-e8`}
            leading={<Sigil source={sigils.paypal} size="row" />}
            title={`PayPal — ${c.states.idnSpoof}`}
            relation={{ kind: "unrelated", page: "xn--pypal-4ve.com", saved: "www.paypal.com" }}
          />
          <EntryRow
            id={`${theme}-e7`}
            leading={<Sigil source={sigils.example} size="row" />}
            title="Grundstücksverkehrsgenehmigungszuständigkeitsübertragungsverordnung"
            detail={c.states.longWord}
            selected
            hint={<KeyHint keys={["enter"]} label={t("popup-hint-fill")} />}
          />
        </div>
        <p class="pb-sentence">
          <Icon name="warning" size="sm" />
          <span>{t("popup-wrong-site")}</span>
        </p>
      </Plate>

      <Plate n={7} plate={c.plates.chip}>
        <div class="pb-row">
          <Chip variant="quiet" icon="plus">
            {t("popup-chip-new")}
          </Chip>
          <Chip variant="quiet" icon="asterisk">
            {t("popup-chip-generator")}
          </Chip>
          <Chip variant="quiet" icon="clock-countdown">
            {t("popup-chip-codes")}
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
            <Chip pressed={false}>{c.states.focus}</Chip>
          </span>
        </div>
      </Plate>

      <Plate n={8} plate={c.plates.button}>
        <div class="pb-row pb-row--center">
          <Button variant="filled" icon="lock-simple">
            {t("lock-unlock")}
          </Button>
          <Button variant="ruled">{t("popup-not-now")}</Button>
          <Button variant="quiet">{t("popup-never-for-site")}</Button>
          <span class="pb-force-focus-wrap">
            <Button variant="ruled">{c.states.focus}</Button>
          </span>
        </div>
        <div class="pb-row pb-row--center">
          <Button variant="ruled" tone="danger">
            {t("device-revoke-confirm")}
          </Button>
          <Button variant="quiet" tone="danger">
            {t("device-revoke-confirm")}
          </Button>
          <Button variant="ruled" disabled>
            {c.states.disabled}
          </Button>
          <Button variant="ruled" busy>
            {t("lock-unlocking")}
          </Button>
          <Button variant="quiet" icon="copy" iconOnly>
            {t("field-copy")}
          </Button>
          <Button variant="quiet" icon="eye" iconOnly>
            {t("field-show")}
          </Button>
        </div>
      </Plate>

      <Plate n={9} plate={c.plates.field}>
        <div class="pb-stack pb-stack--narrow">
          <Field label={t("field-username")} value="anna.berg@example.com" onCopy={copied} />
          <Field label={`${t("field-password")} — ${c.states.hidden}`} value={demoPassword} secret onCopy={copied} actionsVisible />
          <Field label={`${t("field-password")} — ${c.states.shown}`} value={demoPassword} secret onCopy={copied} actionsVisible initiallyRevealed />
          <Field label={`${t("field-password")} — ${c.states.large}`} value={demoPassword} secret onCopy={copied} actionsVisible initiallyLarge />
          <Slip notice={notice} inline />
        </div>
      </Plate>

      <Plate n={10} plate={c.plates.docht}>
        <div class="pb-stack">
          <Spec caption={c.states.live}>
            <div class="pb-row pb-row--center">
              <TotpCode code={demoCodes[liveCode % demoCodes.length] ?? "000000"} onCopy={copied} />
              <Button
                variant="ruled"
                icon="arrows-clockwise"
                onClick={() => {
                  setLiveCode(liveCode + 1);
                }}
              >
                {c.states.newCode}
              </Button>
            </div>
          </Spec>
          <Spec caption={c.states.left21}>
            <TotpCode code="482913" remaining={21} />
          </Spec>
          <Spec caption={c.states.last5}>
            <TotpCode code="482913" remaining={3} />
          </Spec>
          <Spec caption={c.states.reducedMotion}>
            <MotionContext.Provider value="reduce">
              <div data-motion="reduce">
                <TotpCode code="482913" remaining={21} />
              </div>
            </MotionContext.Provider>
          </Spec>
        </div>
      </Plate>

      <Plate n={11} plate={c.plates.thread}>
        <div class="pb-stack pb-stack--threads">
          <StatusThread state={{ kind: "connected" }} hints={[{ keys: ["alt", "P"], label: t("popup-hint-password") }]} />
          <StatusThread state={{ kind: "pending", count: 3 }} />
          <StatusThread state={{ kind: "offline" }} />
          <StatusThread state={{ kind: "locked" }} />
          <StatusThread state={{ kind: "untrusted" }} />
        </div>
      </Plate>

      <Plate n={12} plate={c.plates.dialog}>
        <div class="pr-dialog pb-dialog-inline">
          <DialogPanel
            title={t("device-revoke-title")}
            titleId={`${theme}-revoke`}
            seal={<HomeSeal shape={seal} size="detail" drawn label={t("lock-home-seal-label")} />}
            actions={
              <>
                <Button variant="quiet">{t("common-cancel")}</Button>
                <Button variant="ruled" tone="danger" disabled={deviceName !== "Laptop Küche"}>
                  {t("device-revoke-confirm")}
                </Button>
              </>
            }
          >
            <p>{t("device-revoke-body")}</p>
            <InputField label={t("device-revoke-name", { name: "Laptop Küche" })} value={deviceName} onInput={setDeviceName} />
          </DialogPanel>
        </div>
        <div class="pb-row">
          <Button
            variant="ruled"
            icon="lock-simple"
            onClick={() => {
              setModal(true);
            }}
          >
            {c.states.openModal}
          </Button>
        </div>
        <Dialog
          open={modal}
          onClose={() => {
            setModal(false);
          }}
          title={t("lock-title")}
          seal={<HomeSeal shape={seal} size="detail" drawn unfoldOnMount label={t("lock-home-seal-label")} />}
          actions={
            <Button
              variant="filled"
              onClick={() => {
                setModal(false);
              }}
            >
              {t("lock-unlock")}
            </Button>
          }
        >
          <InputField label={t("lock-password-label")} value="" onInput={noop} type="password" autoFocus />
        </Dialog>
      </Plate>

      <Plate n={13} plate={c.plates.slip}>
        <div class="pb-stack pb-stack--narrow">
          <Slip notice={{ text: t("popup-copied"), kind: "copied", id: 0 }} inline />
          <Slip notice={{ text: t("popup-select-first"), kind: "hint", id: 0 }} inline />
          <Slip notice={{ text: t("popup-copied-other-site", { saved: hostForText("xn--bcher-kva.example") }), kind: "copied", tone: "warning", id: 0 }} inline />
        </div>
        <div class="pb-row">
          <KeyHint keys={["enter"]} label={t("popup-hint-fill")} />
          <KeyHint keys={["shift", "enter"]} label={t("popup-hint-quick-view")} />
          <KeyHint keys={["alt", "P"]} label={t("popup-hint-password")} />
          <KeyHint keys={["alt", "U"]} label={t("popup-hint-username")} />
          <KeyHint keys={["alt", "C"]} label={t("popup-hint-code")} />
          <KeyHint keys={["alt", "G"]} label={t("popup-hint-large")} />
          <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
        </div>
        <div class="pb-row">
          <Spec caption={c.states.mac}>
            <KeyHint keys={["mod", "S"]} label={t("popup-save")} platform="mac" />
          </Spec>
          <Spec caption={c.states.other}>
            <KeyHint keys={["mod", "S"]} label={t("popup-save")} platform="other" />
          </Spec>
        </div>
      </Plate>

      <Plate n={14} plate={c.plates.menu}>
        <div class="pb-menu-stage">
          <Menu
            initiallyOpen
            items={[
              { id: "lock", label: t("popup-menu-lock"), icon: "lock-simple" },
              { id: "settings", label: t("popup-menu-settings"), icon: "gear-six" },
              { id: "vault", label: t("popup-menu-open-vault"), icon: "vault" },
            ]}
          />
        </div>
      </Plate>
    </>
  );
}
