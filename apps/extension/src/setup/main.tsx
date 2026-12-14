// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { render } from "preact";
import { request } from "../shared/channel";

const root = document.getElementById("app");
if (root === null) throw new Error("no #app");
const state = await request("app.state", {});
render(<pre id="state">{JSON.stringify(state.status)}</pre>, root);
