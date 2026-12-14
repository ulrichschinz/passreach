#!/bin/sh
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# H-3 end to end: account + item on a live passreachd, backup while it runs,
# restore into a new directory, the CLI unlocks, reads, writes and syncs
# against the restored server. Usage: backup_sync.sh [PORT]
# (needs `cargo build -p pr-server -p pr-cli` first).
set -eu
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
T="${CARGO_TARGET_DIR:-$ROOT/target}/debug"
PORT="${1:-18981}"
W=$(mktemp -d)
PW='correct horse battery staple 1'
trap 'kill $(cat "$W"/*.pid 2>/dev/null) 2>/dev/null || true; rm -rf "$W"' EXIT
wait_up() { i=0; until nc -z 127.0.0.1 "$PORT" 2>/dev/null; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done; }

"$T/passreachd" --data "$W/live" --port "$PORT" --new-invite --no-rate-limits >"$W/d1.log" 2>&1 & echo $! >"$W/d1.pid"
wait_up; sleep 0.5
LINK=$(awk '/^link/ {print $2}' "$W/d1.log")
printf 'y\n%s\nsaved\n' "$PW" | "$T/passreach" --data-dir "$W/cli" init "$LINK" >/dev/null 2>&1
printf '%s\nsecret-one\n' "$PW" | "$T/passreach" --data-dir "$W/cli" add Before --url https://example.test --username alice >/dev/null 2>&1
"$T/passreachd" backup-key --out "$W/k" >/dev/null
"$T/passreachd" backup --data "$W/live" --key "$W/k" --out "$W/b.prbak" >/dev/null
kill "$(cat "$W/d1.pid")"; rm "$W/d1.pid"; sleep 1
"$T/passreachd" restore --from "$W/b.prbak" --key "$W/k" --data "$W/restored" >/dev/null
"$T/passreachd" --data "$W/restored" --port "$PORT" --no-rate-limits >"$W/d2.log" 2>&1 & echo $! >"$W/d2.pid"
wait_up
printf '%s\n' "$PW" | "$T/passreach" --data-dir "$W/cli" get Before --show 2>&1 | grep -q 'secret-one'
printf '%s\nsecret-two\n' "$PW" | "$T/passreach" --data-dir "$W/cli" add After --url https://example2.test --username bob >/dev/null 2>&1
printf '%s\n' "$PW" | "$T/passreach" --data-dir "$W/cli" sync 2>&1 | grep -q 'Synced'
printf '%s\n' "$PW" | "$T/passreach" --data-dir "$W/cli" ls 2>&1 | grep -q '2 item(s)'
echo "backup_sync: OK"
