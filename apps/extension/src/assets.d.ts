// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Module types for the asset imports Vite resolves (no vite/client types,
// tsconfig sets "types": []).

declare module "*.css";

declare module "*?no-inline" {
  const url: string;
  export default url;
}

declare module "*?raw" {
  const text: string;
  export default text;
}

declare module "*?url" {
  const url: string;
  export default url;
}
