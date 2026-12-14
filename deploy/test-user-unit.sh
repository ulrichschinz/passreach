#!/bin/bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests deploy/systemd/*.service without root and without touching the
# system: runs them as transient USER units (systemd --user), with
# User=/Group=/StateDirectory= dropped, paths moved to a temp dir and a free
# port. Checks: `systemd-analyze verify` of the real units, start with the
# seed key as LoadCredential, /v1/health answers on loopback, the seed is
# stored wrapped, a restart opens it with the credential (same server_id),
# the backup unit writes a backup, cleanup.
# usage: deploy/test-user-unit.sh [PATH-TO-passreachd] [PORT]
set -euo pipefail

BIN=$(realpath "${1:-target/release/passreachd}")
PORT=${2:-47911}
HERE=$(cd "$(dirname "$0")" && pwd)
NAME="pr-unit-test-$$"
T="$HOME/.cache/$NAME"
UDIR="$HOME/.config/systemd/user"
fail() { echo "FAIL: $*" >&2; journalctl --user -u "$NAME*" --no-pager -n 30 >&2 || true; exit 1; }
cleanup() {
    systemctl --user stop "$NAME.service" "$NAME-backup.service" 2>/dev/null || true
    rm -f "$UDIR/$NAME.service" "$UDIR/$NAME-backup.service"
    systemctl --user daemon-reload || true
    rm -rf -- "${T:?}"
}
trap cleanup EXIT

echo "== systemd-analyze verify (real units)"
# verify wants ExecStart binaries to exist; check with the path rewritten.
V=$(mktemp -d)
for u in passreachd.service passreachd-backup.service passreachd-backup.timer; do
    sed "s#/usr/local/bin/passreachd#$BIN#g" "$HERE/systemd/$u" > "$V/$u"
done
systemd-analyze verify "$V/passreachd.service" "$V/passreachd-backup.service" "$V/passreachd-backup.timer" \
    || fail "systemd-analyze verify"

mkdir -p "$T/backups" "$UDIR"   # data/ is created by passreachd
chmod 700 "$T"
( umask 077; head -c 32 /dev/urandom > "$T/seed-key"; "$BIN" backup-key --out "$T/backup.key" >/dev/null )

# User-manager variant of a unit: no User/Group/StateDirectory, temp paths.
userize() {
    sed -e '/^User=/d' -e '/^Group=/d' -e '/^StateDirectory/d' \
        -e "s#/usr/local/bin/passreachd#$BIN#g" \
        -e "s#/var/lib/passreach/data#$T/data#g" \
        -e "s#/var/backups/passreach#$T/backups#g" \
        -e "s#/etc/passreach/#$T/#g" \
        -e "s#127.0.0.1:8787#127.0.0.1:$PORT#g" \
        -e 's#^ProtectHome=yes#ProtectHome=read-only#' \
        -e "s#^\[Service\]#[Service]\nReadWritePaths=$T#" \
        "$1"
}
userize "$HERE/systemd/passreachd.service" > "$UDIR/$NAME.service"
userize "$HERE/systemd/passreachd-backup.service" > "$UDIR/$NAME-backup.service"
systemctl --user daemon-reload

health() {
    for _ in $(seq 1 50); do
        # Any signed HTTP answer counts (bare requests get a signed 400).
        curl -sS -D - -o /dev/null "http://127.0.0.1:$PORT/v1/health" 2>/dev/null \
            | grep -qi '^passreach-server-sig:' && return 0
        sleep 0.2
    done
    return 1
}

echo "== start with the seed key as credential"
systemctl --user start "$NAME.service"
health || fail "no /v1/health on 127.0.0.1:$PORT"
sid() { journalctl --user -u "$NAME.service" --no-pager -o cat | grep '^server_id' | tail -1; }
ID1=$(sid)
[ -n "$ID1" ] || fail "no server_id in the journal"
journalctl --user -u "$NAME.service" --no-pager | grep -q "WARNING" \
    && fail "server warned (seed stored unencrypted?)"
echo "ok: signed answer on loopback, $ID1, no plaintext-seed warning"

echo "== restart: the wrapped seed opens with the credential"
systemctl --user restart "$NAME.service"
health || fail "no health after restart"
sleep 0.5
ID2=$(sid)
[ "$ID1" = "$ID2" ] || fail "server identity changed across restart"
echo "ok: same $ID2 after restart"

echo "== without the credential the server refuses (fail closed)"
systemctl --user stop "$NAME.service"
if CREDENTIALS_DIRECTORY= timeout 5 "$BIN" --data "$T/data" --listen "127.0.0.1:$PORT" >/dev/null 2>"$T/err"; then
    fail "server started without the seed key"
fi
grep -q "stored wrapped" "$T/err" || fail "unexpected error: $(cat "$T/err")"
echo "ok: refused: $(head -1 "$T/err")"

echo "== backup unit (server running)"
systemctl --user start "$NAME.service"
health || fail "no health"
systemctl --user start "$NAME-backup.service" || fail "backup unit failed"
ls "$T/backups"/passreachd-*.prbak >/dev/null 2>&1 || fail "no backup file"
echo "ok: $(ls "$T/backups")"

echo "== sandbox as applied"
systemctl --user show "$NAME.service" -p NoNewPrivileges -p ProtectSystem -p IPAddressDeny -p MemoryDenyWriteExecute

echo "ALL OK"
