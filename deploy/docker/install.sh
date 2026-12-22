#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Installs the PassReach server with Docker Compose and its own Tailscale
# node, in one go: checks the machine, builds the image, creates directories
# and keys, joins the tailnet, installs the daily backup, runs the health
# check and prints the first invitation.
#
# usage: sudo deploy/docker/install.sh [--check] [--authkey-file FILE]
#                                      [--for NAME] [--no-invite]
#
#   --check              only check the requirements, change nothing
#   --authkey-file FILE  read the Tailscale auth key from FILE instead of
#                        asking for it (FILE is not changed)
#   --for NAME           whom the first invitation is for
#   --no-invite          do not create an invitation
#
# Before: in the Tailscale admin console allow the tag "tag:passreach",
# enable MagicDNS and HTTPS certificates, and generate an auth key (see
# README.md next to this file). Running it again updates the server; keys,
# data and the tailnet node stay.
set -euo pipefail

HERE=$(dirname "$(readlink -f "$0")")
PD="$HERE/passreach-docker"
SRV=/srv/passreach
AUTHKEY=/etc/passreach/ts-authkey
LINK=/usr/local/sbin/passreach-docker
MIN_FREE_MB=6000

CHECK=0
INVITE=1
KEYFILE=
FOR=
while [ $# -gt 0 ]; do
    case "$1" in
        --check) CHECK=1; shift ;;
        --authkey-file) KEYFILE=${2:?--authkey-file needs a file}; shift 2 ;;
        --for) FOR=${2:?--for needs a name}; shift 2 ;;
        --no-invite) INVITE=0; shift ;;
        -h|--help) sed -n '5,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "install.sh: unknown argument $1 (see --help)" >&2; exit 2 ;;
    esac
done

step() { printf '\n== %s\n' "$*"; }
ok() { printf 'ok    %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

dc() { docker compose -f "$HERE/compose.yaml" "$@"; }
ts_json() { dc exec -T tailscale tailscale status --json --peers=false 2>/dev/null; }
# grep without -q reads all input, so the pipe cannot fail under pipefail.
node_running() { ts_json | grep '"BackendState": *"Running"' >/dev/null; }

# Waits up to $1 seconds until the node is signed in to the tailnet.
wait_node() {
    local end=$((SECONDS + $1))
    while [ "$SECONDS" -lt "$end" ]; do
        if node_running; then return 0; fi
        sleep 2
    done
    return 1
}

[ "$(id -u)" = 0 ] || die "run as root: sudo $0"

# 1. Requirements -----------------------------------------------------------

step "Checking this machine"
[ "$(uname -s)" = Linux ] || die "Linux is required"
case "$(uname -m)" in
    x86_64|aarch64) ok "Linux $(uname -m)" ;;
    *) die "unsupported architecture $(uname -m) (x86_64 or arm64)" ;;
esac
command -v docker >/dev/null || die "docker is missing: https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 || die "the docker daemon does not answer (systemctl enable --now docker)"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is missing"
docker buildx version >/dev/null 2>&1 || die "the docker buildx plugin is missing"
ok "docker $(docker version --format '{{.Server.Version}}'), compose $(docker compose version --short)"

# deploy/install.sh uses the same key files with another owner.
if [ -e /etc/systemd/system/passreachd.service ]; then
    die "this machine already runs PassReach without Docker (passreachd.service); both use /etc/passreach"
fi
if [ -d /run/systemd/system ]; then
    SYSTEMD=1
    ok "systemd (daily backup)"
else
    SYSTEMD=0
    warn "no systemd: set up a daily 'passreach-docker backup' yourself"
fi
root=$(docker info --format '{{.DockerRootDir}}')
if free=$(df -Pm "$root" 2>/dev/null | awk 'NR==2 {print $4}') && [ -n "$free" ]; then
    if [ "$free" -ge "$MIN_FREE_MB" ]; then
        ok "disk space: $free MiB free in $root"
    else
        warn "only $free MiB free in $root; the build needs about $MIN_FREE_MB MiB"
    fi
fi
if [ -n "$KEYFILE" ] && [ ! -r "$KEYFILE" ]; then die "cannot read $KEYFILE"; fi

if [ "$CHECK" = 1 ]; then
    echo
    echo "Requirements are met. Nothing was changed."
    exit 0
fi

# 2. Image, directories, keys -----------------------------------------------

step "Building the server image (the first build takes several minutes)"
"$PD" build

step "Directories and keys"
"$PD" init

# 3. Tailnet ----------------------------------------------------------------

step "Joining the tailnet"
if ! node_running && [ -s "$SRV/tailscale/tailscaled.state" ]; then
    # Installed before, but stopped: the saved state may be enough.
    echo "Trying the saved sign-in (up to 30 seconds) ..."
    dc up -d --no-deps tailscale
    wait_node 30 || dc stop tailscale
fi
if node_running; then
    ok "already signed in"
else
    if [ -n "$KEYFILE" ]; then
        key=$(cat "$KEYFILE")
    else
        [ -r /dev/tty ] && [ -t 0 ] || die "no terminal to ask for the auth key: use --authkey-file FILE"
        echo "Paste the Tailscale auth key (tag:passreach) and press Enter; it is not shown."
        read -rs -p "Auth key: " key </dev/tty
        echo
    fi
    key=$(printf '%s' "$key" | tr -d '[:space:]')
    case "$key" in
        "") die "no auth key given" ;;
        tskey-api-*|tskey-client-*) die "that is an API or OAuth key; generate an auth key (tskey-auth-...)" ;;
    esac
    # The key is single-use: whatever happens, it does not stay on the disk.
    trap 'truncate -s 0 "$AUTHKEY"' EXIT
    printf '%s' "$key" > "$AUTHKEY"
    unset key
    dc up -d --no-deps --force-recreate tailscale
    if ! wait_node 60; then
        dc logs --no-log-prefix --tail 15 tailscale >&2 || true
        dc stop tailscale >/dev/null 2>&1 || true
        die "the node could not sign in to the tailnet (log above). Common causes: the key was used before or has expired, tag:passreach is missing in the policy, or a firewall blocks outgoing traffic of Docker containers. Run this script again with a new key."
    fi
    truncate -s 0 "$AUTHKEY"
    trap - EXIT
    ok "signed in; the auth key is deleted from this machine"
fi

# 4. Server -----------------------------------------------------------------

step "Starting the server"
"$PD" up
url=$("$PD" url)

step "Daily backup"
ln -sfn "$PD" "$LINK"
if [ "$SYSTEMD" = 1 ]; then
    install -m 0644 "$HERE"/systemd/passreach-docker-backup.{service,timer} /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now passreach-docker-backup.timer
    ok "every night at about 03:30, kept 30 days in $SRV/backups"
fi
"$PD" backup

step "Health check"
report=$("$PD" admin doctor) || { printf '%s\n' "$report"; die "the health check found a problem (above)"; }
printf '%s\n' "$report"

# Without certificates `tailscale serve` has no HTTPS address to serve.
if ts_json | tr -d ' \n\t' | grep '"CertDomains":\["' >/dev/null; then
    ok "HTTPS certificates are enabled in the tailnet"
else
    die "HTTPS certificates are not enabled in the tailnet, so no device can reach the server. Enable MagicDNS and HTTPS certificates in the Tailscale admin console (DNS), then run this script again."
fi

# 5. First invitation -------------------------------------------------------

if [ "$INVITE" = 1 ]; then
    step "First invitation"
    if [[ $report == *"empty (no account yet)"* ]]; then
        if [ -n "$FOR" ]; then "$PD" invite --for "$FOR"; else "$PD" invite; fi
        echo
        echo "The link creates one account and is shown only now."
    else
        ok "the server already has an account or an invitation; for another one: sudo passreach-docker invite"
    fi
fi

cat <<EOF

PassReach is installed: $url (only for devices in your tailnet)
  - keep copies of /etc/passreach/seed-key and /etc/passreach/backup.key OFF this machine
  - keep this checkout where it is: $HERE
  - status, logs, invitations, backup: sudo passreach-docker (without arguments: help)
EOF
