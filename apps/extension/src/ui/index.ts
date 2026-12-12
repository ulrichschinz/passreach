// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// PassReach component library (docs/09 §6). Importing it loads the tokens,
// the bundled fonts and the component styles.

import "../../../../design/dist/tokens.css";
import "./base.css";
import "./ui.css";

export { Button } from "./Button";
export { Chip } from "./Chip";
export { Dialog, DialogPanel } from "./Dialog";
export { EntryRow, EntrySection, splitHost } from "./EntryRow";
export { Field, InputField, MASK } from "./Field";
export { Icon, type IconName } from "./Icon";
export { KeyHint, type Key } from "./KeyHint";
export { Menu, type MenuItem } from "./Menu";
export { MotionContext, useReducedMotion } from "./motion";
export { charKind, LargeDisplay, PasswordText } from "./PasswordText";
export { ReachLine, reachMode, type ReachMode } from "./ReachLine";
export { Sigil, type SigilSize, type SigilSource } from "./Sigil";
export { StatusThread, type SyncState } from "./StatusThread";
export { builtinLocalizer, LocalizerContext, useT, type Localizer, type MessageId } from "./strings";
export { Toast } from "./Toast";
export { TotpCode } from "./TotpCode";
