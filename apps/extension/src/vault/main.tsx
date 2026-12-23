// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { mount } from "../app/boot";
import { ConfirmHost } from "../app/PasswordDialog";
import { VaultApp } from "./Shell";

mount("vault", () => (
  <>
    <VaultApp />
    <ConfirmHost />
  </>
));
