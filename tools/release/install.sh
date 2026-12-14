#!/bin/sh
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
#
# Installs passreach, passreachd and passreach-admin for the current user,
# with the man page and the shell completions. No root needed.
#
# usage: tools/release/install.sh [--archive FILE.tar.gz | --from-source]
#                                 [--prefix DIR] [--service] [--dry-run]
#        tools/release/install.sh --uninstall [--prefix DIR] [--dry-run]
#
#   --archive FILE  install from a release archive (just release-native). The
#                   checksum file FILE.sha256 must sit next to it and match;
#                   there is no way to skip that check.
#   --from-source   build from this checkout (cargo build --release --locked).
#   (neither)       use dist/passreach-<version>-<platform>.tar.gz of this
#                   checkout if it exists, otherwise build from source.
#   --prefix DIR    install below DIR (default ~/.local): DIR/bin,
#                   DIR/share/man/man1, DIR/share/{bash-completion,zsh,fish}.
#   --service       also start passreachd as a user service on 127.0.0.1:8787
#                   (launchd on macOS, systemd --user on Linux) with a seed key
#                   (created once, never overwritten).
#   --uninstall     remove exactly the files a previous run installed (and the
#                   user service). Data directories and keys stay.
#   --dry-run       print the steps, change nothing.
# Running it again updates the programs; keys and data are never touched.
set -eu

PREFIX=${HOME:?HOME is not set}/.local
ARCHIVE=
MODE=auto
SERVICE=0
DRY=0
UNINSTALL=0
while [ $# -gt 0 ]; do
    case "$1" in
        --archive) ARCHIVE=${2:?--archive needs a file}; MODE=archive; shift 2 ;;
        --from-source) MODE=source; shift ;;
        --prefix) PREFIX=${2:?--prefix needs a directory}; shift 2 ;;
        --service) SERVICE=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --dry-run) DRY=1; shift ;;
        -h|--help) sed -n '5,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "install.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
case "$PREFIX" in
    /*) ;;
    *) echo "install.sh: --prefix must be an absolute path" >&2; exit 2 ;;
esac

REPO=$(cd "$(dirname "$0")/../.." && pwd)
MANIFEST=$PREFIX/share/passreach/install-manifest
SERVER_DATA=${PASSREACH_SERVER_DATA:-$HOME/.passreach-server}
SEED_KEY=${PASSREACH_SEED_KEY:-$HOME/.config/passreachd-seed-key}
LAUNCHD_LABEL=org.passreach.passreachd
LAUNCHD_PLIST=$HOME/Library/LaunchAgents/$LAUNCHD_LABEL.plist
SYSTEMD_UNIT=$HOME/.config/systemd/user/passreachd.service

say() { echo "install.sh: $*"; }
die() { echo "install.sh: $*" >&2; exit 1; }
run() {
    if [ "$DRY" = 1 ]; then echo "+ $*"; else "$@"; fi
}

sha256_of() {
    if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    elif command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else die "neither shasum nor sha256sum found; cannot verify the archive"
    fi
}

platform_label() {
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) echo macos-arm64 ;;
        Darwin-x86_64) echo macos-x86_64 ;;
        Linux-x86_64) echo linux-x86_64 ;;
        Linux-aarch64|Linux-arm64) echo linux-arm64 ;;
        *) die "unsupported platform $(uname -s)-$(uname -m)" ;;
    esac
}

stop_service() {
    case "$(uname -s)" in
        Darwin)
            if [ -f "$LAUNCHD_PLIST" ]; then
                run launchctl bootout "gui/$(id -u)/$LAUNCHD_LABEL" 2>/dev/null || true
            fi ;;
        Linux)
            if [ -f "$SYSTEMD_UNIT" ] && command -v systemctl >/dev/null 2>&1; then
                run systemctl --user stop passreachd.service 2>/dev/null || true
            fi ;;
    esac
}

# --- uninstall ---------------------------------------------------------------
if [ "$UNINSTALL" = 1 ]; then
    [ -f "$MANIFEST" ] || die "nothing to uninstall: $MANIFEST not found"
    stop_service
    if [ -f "$LAUNCHD_PLIST" ]; then run rm -f "$LAUNCHD_PLIST"; fi
    if [ -f "$SYSTEMD_UNIT" ]; then
        run systemctl --user disable passreachd.service 2>/dev/null || true
        run rm -f "$SYSTEMD_UNIT"
    fi
    # Only paths below PREFIX that this script wrote are removed.
    while IFS= read -r f; do
        case "$f" in
            "$PREFIX"/*) case "$f" in *..*) continue ;; esac; run rm -f "$f" ;;
        esac
    done < "$MANIFEST"
    run rm -f "$MANIFEST"
    say "removed. Kept: server data $SERVER_DATA, seed key $SEED_KEY, CLI data ~/.passreach"
    exit 0
fi

# --- get the files -------------------------------------------------------------
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/passreach-install.XXXXXX")
trap 'rm -rf -- "${STAGE:?}"' EXIT INT TERM

if [ "$MODE" = auto ]; then
    version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$REPO/Cargo.toml" 2>/dev/null | head -n 1)
    candidate=$REPO/dist/passreach-$version-$(platform_label).tar.gz
    if [ -n "$version" ] && [ -f "$candidate" ]; then
        ARCHIVE=$candidate; MODE=archive
    else
        MODE=source
    fi
fi

if [ "$MODE" = archive ]; then
    [ -f "$ARCHIVE" ] || die "no archive $ARCHIVE"
    [ -f "$ARCHIVE.sha256" ] || die "no checksum file $ARCHIVE.sha256: refusing an unverified archive"
    want=$(cut -d' ' -f1 < "$ARCHIVE.sha256")
    got=$(sha256_of "$ARCHIVE")
    [ -n "$want" ] && [ "$want" = "$got" ] || die "checksum mismatch for $ARCHIVE (expected $want, got $got)"
    say "checksum ok: $got"
    top=$(basename "$ARCHIVE" .tar.gz)
    # Refuse entries outside the archive's own top directory.
    tar tzf "$ARCHIVE" > "$STAGE/list" || die "cannot read $ARCHIVE"
    while IFS= read -r entry; do
        case "$entry" in
            "$top"/*) case "$entry" in *../*|*/..) die "unsafe path in archive: $entry" ;; esac ;;
            "$top") ;;
            *) die "unexpected path in archive: $entry" ;;
        esac
    done < "$STAGE/list"
    tar xzf "$ARCHIVE" -C "$STAGE"
    SRC=$STAGE/$top
else
    command -v cargo >/dev/null 2>&1 || die "cargo not found: install rustup (handbook chapter 2) or use --archive"
    say "building from source in $REPO (release build, takes a few minutes)"
    if [ "$DRY" = 1 ]; then
        echo "+ cargo build --release --locked -p pr-server -p pr-cli -p pr-admin"
        SRC=$REPO/target/release
    else
        (cd "$REPO" && cargo build --release --locked -p pr-server -p pr-cli -p pr-admin)
        SRC=$STAGE/src
        mkdir -p "$SRC"
        for b in passreachd passreach passreach-admin; do cp "$REPO/target/release/$b" "$SRC/"; done
        "$SRC/passreach" man > "$SRC/passreach.1"
        "$SRC/passreach" completions bash > "$SRC/passreach.bash"
        "$SRC/passreach" completions zsh > "$SRC/_passreach"
        "$SRC/passreach" completions fish > "$SRC/passreach.fish"
    fi
fi

if [ "$DRY" = 0 ]; then
    for f in passreachd passreach passreach-admin passreach.1 passreach.bash _passreach passreach.fish; do
        [ -f "$SRC/$f" ] || die "missing $f in the installation source"
    done
fi

# --- install -------------------------------------------------------------------
stop_service
: > "$STAGE/manifest"
put() { # put MODE SOURCE TARGET
    run install -d -m 0755 "$(dirname "$3")"
    run install -m "$1" "$2" "$3"
    echo "$3" >> "$STAGE/manifest"
}
for b in passreachd passreach passreach-admin; do
    put 0755 "$SRC/$b" "$PREFIX/bin/$b"
done
put 0644 "$SRC/passreach.1" "$PREFIX/share/man/man1/passreach.1"
put 0644 "$SRC/passreach.bash" "$PREFIX/share/bash-completion/completions/passreach"
put 0644 "$SRC/_passreach" "$PREFIX/share/zsh/site-functions/_passreach"
put 0644 "$SRC/passreach.fish" "$PREFIX/share/fish/vendor_completions.d/passreach.fish"
run install -d -m 0755 "$(dirname "$MANIFEST")"
if [ "$DRY" = 0 ]; then cp "$STAGE/manifest" "$MANIFEST"; fi

# --- user service ----------------------------------------------------------------
if [ "$SERVICE" = 1 ]; then
    run install -d -m 0700 "$SERVER_DATA"
    run install -d -m 0700 "$(dirname "$SEED_KEY")"
    if [ ! -e "$SEED_KEY" ]; then
        run sh -c "umask 077 && head -c 32 /dev/urandom > '$SEED_KEY'"
        say "created the seed key $SEED_KEY: copy it OFF this machine; without it the server identity is lost"
    fi
    run chmod 0600 "$SEED_KEY"
    case "$(uname -s)" in
        Darwin)
            run install -d -m 0755 "$(dirname "$LAUNCHD_PLIST")"
            if [ "$DRY" = 0 ]; then
                cat > "$LAUNCHD_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LAUNCHD_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PREFIX/bin/passreachd</string>
    <string>--data</string><string>$SERVER_DATA</string>
    <string>--seed-key</string><string>$SEED_KEY</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$SERVER_DATA/passreachd.log</string>
  <key>StandardErrorPath</key><string>$SERVER_DATA/passreachd.log</string>
</dict>
</plist>
EOF
            else
                echo "+ write $LAUNCHD_PLIST"
            fi
            run launchctl bootstrap "gui/$(id -u)" "$LAUNCHD_PLIST"
            say "passreachd runs as launchd agent $LAUNCHD_LABEL on http://127.0.0.1:8787" ;;
        Linux)
            command -v systemctl >/dev/null 2>&1 || die "--service needs systemd on Linux"
            run install -d -m 0755 "$(dirname "$SYSTEMD_UNIT")"
            if [ "$DRY" = 0 ]; then
                cat > "$SYSTEMD_UNIT" <<EOF
[Unit]
Description=PassReach server (alpha, loopback only)

[Service]
ExecStart=$PREFIX/bin/passreachd --data $SERVER_DATA --seed-key $SEED_KEY
Restart=on-failure
UMask=0077

[Install]
WantedBy=default.target
EOF
            else
                echo "+ write $SYSTEMD_UNIT"
            fi
            run systemctl --user daemon-reload
            run systemctl --user enable --now passreachd.service
            say "passreachd runs as systemd user unit passreachd.service on http://127.0.0.1:8787" ;;
    esac
    say "for an invitation: stop the service, run '$PREFIX/bin/passreach-admin --data $SERVER_DATA invite create --seed-key $SEED_KEY', start the service again (handbook chapter 2)"
fi

if [ "$SERVICE" = 0 ]; then # an earlier --service run: start it again with the new binary
    if [ "$(uname -s)" = Darwin ] && [ -f "$LAUNCHD_PLIST" ]; then
        run launchctl bootstrap "gui/$(id -u)" "$LAUNCHD_PLIST"
    elif [ -f "$SYSTEMD_UNIT" ] && command -v systemctl >/dev/null 2>&1; then
        run systemctl --user start passreachd.service
    fi
fi

say "installed into $PREFIX (list: $MANIFEST)"
case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) say "note: $PREFIX/bin is not on your PATH; add: export PATH=\"$PREFIX/bin:\$PATH\"" ;;
esac
