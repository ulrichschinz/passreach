# 0739 — Test control as a cargo feature; seed key file and purpose

- Status: accepted; supersedes the AAD purpose and the file mode rule of ADR 0694
- Date: 2026-12-22
- Work package: S-01, O-01 (server review S-10, S-11)

## Context
`--test-control` opens `/mock/*` and switches off client signature checks. It
was in every release binary and worked on real data. The seed key check
refused systemd credentials, which a service can get with mode 0440. The
wrapped seed used the purpose `device-keys` of the clients.

## Decision
1. `--test-control` exists only with the cargo feature `test-control` of
   `pr-server`, and `/mock/*` only with `control` of `pr-mock-server`, which
   the server does not enable by default. Release builds and images set
   neither. `just test-release-server` tests that build, because
   `--all-features` in `just test` turns the feature on.
2. A data directory used with `--test-control` is marked for good. A normal
   start refuses it, and `--test-control` refuses a real one.
3. A seed key file directly in `$CREDENTIALS_DIRECTORY` may be readable by
   its group. Elsewhere the old rule stays: nobody but the owner.
4. New wrapped seeds use the purpose `server-seed` (`ServerSeedHeader`,
   SCR-13). An old one still opens and is sealed again at the next start.

## Consequences
- Contract tests against `passreachd` need `--features test-control`.
- An older `passreachd` cannot open a seed that was sealed again; it refuses
  to start and creates no new identity.
- Tests: `test_control_is_not_compiled_in`,
  `test_control_and_real_data_are_kept_apart`,
  `a_real_server_has_no_control_endpoints`,
  `a_systemd_credential_may_be_group_readable`.
