# syntax=docker/dockerfile:1.7
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# passreachd + passreach-admin in a small runtime image. Build from the
# repository root (compose.yaml does this):
#   docker build -f deploy/docker/Dockerfile -t passreach/passreachd:local .
# Base images are pinned by digest; raise them together with
# rust-toolchain.toml.

FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
WORKDIR /src
COPY . .
# The image already carries the pinned toolchain (1.100.1). The toolchain file
# would additionally install the wasm targets and lint components, which the
# server does not need. .cargo/config.toml stays: it keeps libcrux portable-only
# (ADR 0301/0542).
RUN rm -f rust-toolchain.toml
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p pr-server -p pr-admin \
 && install -D -m 0755 target/release/passreachd /out/passreachd \
 && install -D -m 0755 target/release/passreach-admin /out/passreach-admin

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# Fixed numeric ids: the host owns /srv/passreach/data and the key files
# under /etc/passreach with this uid (see deploy/docker/passreach-docker).
RUN groupadd --gid 10001 passreach \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin passreach
COPY --from=build /out/ /usr/local/bin/
USER 10001:10001
# Loopback only (the server refuses anything else); the tailscale container
# shares this network namespace and proxies HTTPS to it.
ENTRYPOINT ["/usr/local/bin/passreachd"]
# --trusted-proxy: rate limits and the log use the client address that
# `tailscale serve` puts into X-Forwarded-For.
CMD ["--data", "/data", "--seed-key", "/run/secrets/seed-key", "--listen", "127.0.0.1:8787", "--trusted-proxy"]
