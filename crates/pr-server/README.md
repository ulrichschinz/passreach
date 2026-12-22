<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# pr-server (`passreachd`) — sprint alpha

Local PassReach server for the `/v1` API of `spec/api.md`.

```sh
cargo run -p pr-server -- --data ./pr-data --new-invite   # 127.0.0.1:8787
cargo run -p pr-server -- --data ./pr-data --port 9000
```

Options: `--data DIR` (required), `--port N` (default 8787), `--listen ADDR`
(loopback only), `--new-invite` (adds an invitation and prints its token as
hex; valid for 7 days), `--trusted-proxy` (take the client address from the
last entry of `X-Forwarded-For`, for connections from loopback only),
`--no-rate-limits`, `--no-request-log`, `--seed-key FILE`.

Contract tests need `--features test-control`; only then does `--test-control`
exist (opens the F-05 `/mock/*` control endpoints and accepts placeholder
client signatures, in a data directory of its own; ADR 0739). Release builds
and images do not have it.

## How it is built

The request pipeline and endpoint logic are the F-05 mock's
(`tools/mock-server`, used as a library). passreachd plugs in:

- a real server identity: composite ML-DSA-87 + ECDSA P-384 key from
  pr-crypto, label `passreach/v1/server-response`; `server_id = H(srv_sig_pub)`;
  the key seed is kept in SQLite;
- real client-signature checks (pr-account `ChainState::verify_full` with
  `Composite`): account creation (genesis), every chain append (also through
  envelope, recovery, rekey, restore), `POST /v1/auth/device` (`AuthSigInput`),
  `POST /v1/auth/identity` (`IdentityAuthSigInput`), and commit signatures
  (account creation, `POST /v1/vaults`, commit push) under the author's
  `DK_sig_pub`;
- tokens, nonces and the verifier pepper from pr-crypto's OS randomness;
- persistence: before a change is answered the durable state (accounts,
  chains, envelopes, verifiers, devices, grants, vaults, commits, records,
  invitations, sessions, audit) is written as one CBOR snapshot into
  `DIR/passreachd.sqlite3` (WAL, `synchronous=FULL`, file mode 0600). If that fails, the answer is `503` and the change is undone (ADR 0735). Completed attachments are rows of their own.

## Not in the alpha

Unix socket, TLS, standby. Open pairing
mailboxes (hello, decision, sealed hand-over: public or sealed data only)
are part of the persisted state, so a restart during a pairing keeps it.
Rate limits are the mock's (api.md §1.6 defaults, on by default).
