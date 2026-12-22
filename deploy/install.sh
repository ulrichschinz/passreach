#!/bin/sh
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Installs passreachd on a Linux home server with systemd:
#   - system user "passreach", data in /var/lib/passreach/data (0700)
#   - /etc/passreach (root, 0700) with a seed key and a backup key (0600),
#     created once and never overwritten; both reach the service only as
#     systemd credentials (LoadCredential=)
#   - passreachd.service on 127.0.0.1:8787 (loopback only), daily backup timer
#   - Tailscale is NOT touched: see deploy/tailscale/README.md
#
# Build first: cargo build --release -p pr-server -p pr-admin
# usage: sudo deploy/install.sh [--binary PATH] [--no-start] [--dry-run]
# Idempotent: running it again updates binary and units, keeps keys and data.
set -eu

BIN_SRC=target/release/passreachd
START=1
DRY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --binary) BIN_SRC=${2:?--binary needs a path}; shift 2 ;;
        --no-start) START=0; shift ;;
        --dry-run) DRY=1; shift ;;
        -h|--help) sed -n '5,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "install.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done

HERE=$(cd "$(dirname "$0")" && pwd)
UNITS="$HERE/systemd"
BIN=/usr/local/bin/passreachd
ETC=/etc/passreach
BACKUPS=/var/backups/passreach

run() {
    if [ "$DRY" = 1 ]; then echo "+ $*"; else "$@"; fi
}

if [ "$DRY" = 0 ] && [ "$(id -u)" != 0 ]; then
    echo "install.sh: run as root (sudo), or use --dry-run to see the steps" >&2
    exit 1
fi
[ -x "$BIN_SRC" ] || { echo "install.sh: no executable $BIN_SRC (cargo build --release -p pr-server, or --binary PATH)" >&2; exit 1; }
for u in passreachd.service passreachd-backup.service passreachd-backup.timer; do
    [ -f "$UNITS/$u" ] || { echo "install.sh: missing $UNITS/$u" >&2; exit 1; }
done
command -v systemctl >/dev/null || { echo "install.sh: systemd is required" >&2; exit 1; }

# The Docker deployment (deploy/docker) keeps its keys in the same files, owned
# by its container user; step 3 would lock that server out of them.
if [ -e "$ETC/ts-authkey" ] || [ -e /srv/passreach/data ]; then
    echo "install.sh: this machine runs the Docker deployment (deploy/docker); both use $ETC" >&2
    exit 1
fi

# 1. user and directories
if ! id passreach >/dev/null 2>&1; then
    run useradd --system --home-dir /var/lib/passreach --no-create-home \
        --shell /usr/sbin/nologin passreach
fi
run install -d -m 0700 -o root -g root "$ETC"
run install -d -m 0700 -o passreach -g passreach "$BACKUPS"

# 2. binary (stop first so the running file is not replaced under it)
if [ "$DRY" = 0 ] && systemctl is-active --quiet passreachd.service; then
    run systemctl stop passreachd.service
    WAS_RUNNING=1
else
    WAS_RUNNING=0
fi
run install -m 0755 "$BIN_SRC" "$BIN"
ADMIN_SRC="$(dirname "$BIN_SRC")/passreach-admin"
if [ -x "$ADMIN_SRC" ]; then
    run install -m 0755 "$ADMIN_SRC" /usr/local/bin/passreach-admin
    # Runs passreach-admin as the service user with the seed key as a
    # credential, so the key never lands in a file the user can read.
    run install -m 0755 "$HERE/passreach-admin-svc" /usr/local/sbin/passreach-admin-svc
fi

# 3. keys: created once, never overwritten, never printed
if [ ! -e "$ETC/seed-key" ]; then
    # Under a temporary name first: an interrupted run leaves no short key.
    run sh -c "umask 077 && head -c 32 /dev/urandom > '$ETC/seed-key.new' && \\
        [ \$(wc -c < '$ETC/seed-key.new') -eq 32 ] && sync '$ETC/seed-key.new' && \\
        mv '$ETC/seed-key.new' '$ETC/seed-key'"
    echo "created $ETC/seed-key: copy it OFF this machine; without it the server identity is lost"
fi
if [ ! -e "$ETC/backup.key" ]; then
    run "$BIN" backup-key --out "$ETC/backup.key"
fi
run chmod 0600 "$ETC/seed-key" "$ETC/backup.key"
run chown root:root "$ETC/seed-key" "$ETC/backup.key"

# 4. units
run install -m 0644 "$UNITS/passreachd.service" "$UNITS/passreachd-backup.service" \
    "$UNITS/passreachd-backup.timer" /etc/systemd/system/
run systemctl daemon-reload
run systemctl enable passreachd.service passreachd-backup.timer
if [ "$START" = 1 ] || [ "$WAS_RUNNING" = 1 ]; then
    run systemctl restart passreachd.service
    run systemctl start passreachd-backup.timer
    if [ "$DRY" = 0 ]; then
        sleep 1
        systemctl --no-pager --lines=5 status passreachd.service || true
    fi
fi

cat <<EOF

passreachd is installed (loopback 127.0.0.1:8787, data /var/lib/passreach/data).
Next steps (docs/handbook/en/03-server.md, "Running as a service"):
  - keep copies of $ETC/seed-key and $ETC/backup.key OFF this machine
  - invitation:  sudo systemctl stop passreachd
                 sudo passreach-admin-svc invite create --url https://<machine>.<tailnet>.ts.net
                 sudo systemctl start passreachd
  - tailnet:     deploy/tailscale/README.md  (tailscale serve, never funnel)
EOF
