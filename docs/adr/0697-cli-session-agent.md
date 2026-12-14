# 0697 — CLI session agent

- Status: accepted
- Date: 2026-12-14
- Work package: H-5

## Context
One-shot CLI commands unlocked and signed in to the server every time, so
`passreachd` had to run with `--no-rate-limits`. H-5 asks for a short-lived
session so the default rate limits can stay on.

## Decision
- `passreach unlock` (outside `shell`) reads the master password and starts
  `passreach __agent` in its own process group. The password goes to the
  child over a pipe, once; nothing is written to disk. The child unlocks,
  binds `<data_dir>/run/agent.sock` (directory 0700, socket 0600), answers
  `ok` and serves requests.
- Wire format (local only, not part of `spec/`): request = argv words, each
  terminated by NUL, then EOF; reply = one code byte (`0` ok + stdout text,
  `1` error text, `2` fall back) and the text.
- Only read commands are served: `ls search get copy status sync generate`
  (and aliases). Both sides check the list. `add`, `edit`, `rm` and anything
  that prompts keep the old path (password, own sign-in, sync before exit).
- Idle timeout 15 min (`07`/`08`), `PASSREACH_AGENT_IDLE_SECS` overrides it.
  On timeout, `passreach lock`, socket removal or a client that locked
  itself, the agent locks the client and exits.
- Fail closed: no agent, an unreachable socket or reply `2` makes the
  command fall back to asking for the password. A reprompt item fails in the
  agent (no terminal) instead of showing the secret.

## Consequences
- 30 one-shot commands in a row against a default `passreachd` succeed.
- While the agent runs, any process of the same user can read secrets
  through it (like ssh-agent). Accepted for the CLI; documented in the
  security guide. No peer-credential check (std has none stable).
- Writes still sign in each time; about five writes per minute hit the
  sign-in limit. Serving writes through the agent is follow-up work.
