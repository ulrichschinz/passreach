// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0
//
// domutils 4 fixes GHSA-42h4-gpjh-8xhf but no longer re-exports these
// functions of domhandler, which css-select 5 looks for. All other code is
// the fixed domutils. Remove with the override, see ADR 0007.
const { hasChildren, isCDATA, isComment, isDocument, isTag, isText } = require("domhandler");

module.exports = { ...require("domutils-fixed"), hasChildren, isCDATA, isComment, isDocument, isTag, isText };
