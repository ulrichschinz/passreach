// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// PassReach component library (docs/09 §6). Importing it loads the tokens,
// the bundled fonts and the component styles. Texts come from I-01's
// localizer through TextContext (ADR 0446).

import "../../../../design/dist/tokens.css";
import "./base.css";
import "./ui.css";
import "./popup.css";

export { Button } from "./Button";
export { Chip } from "./Chip";
export { Dialog, DialogPanel } from "./Dialog";
export { EntryRow, EntrySection, type Relation } from "./EntryRow";
export { Field, InputField, MASK } from "./Field";
export { HomeSeal, type HomeSealShape } from "./HomeSeal";
export { Logo } from "./Logo";
export { compareHosts, diffHost, diffLabels, HostCompared, HostName, SiteCompared } from "./HostName";
export { displayHost, hostForText, toUnicodeHost, type HostDisplay } from "./punycode";
export { useAnswerGuard, type AnswerGuard, type OpenedBy } from "./guard";
export { Icon, type IconName } from "./Icon";
export { detectPlatform, KeyHint, type Key, type Platform } from "./KeyHint";
export { Menu, type MenuItem } from "./Menu";
export { MotionContext, useReducedMotion } from "./motion";
export { charKind, LargeDisplay, PasswordText } from "./PasswordText";
export { ReachLine, reachMode, type ReachMode } from "./ReachLine";
export { ListSigil, Sigil, type SigilSize, type SigilSource } from "./Sigil";
export { StatusThread, UntrustedBanner, type Hint, type SyncState } from "./StatusThread";
export { I01_IDS, TextContext, useLocale, useText, type TextId, type TextSource } from "./text";
export { Slip, timedNotice, type Notice } from "./Toast";
export { TotpCode } from "./TotpCode";
