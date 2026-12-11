# 06 — Tailscale-first operations for a self-hosted password vault

State verified on 2026-12-10. Planning input only; nothing was built or tested.

**How to read the evidence.** Three grades are used:

- **[P]** primary source read directly in this session (Tailscale docs as Markdown, GitHub release notes, source code at a tag, project docs).
- **[S]** read through a summarising fetch tool or a search-result digest; wording may be imprecise.
- **UNVERIFIED** not checked (general knowledge or inference). After the verification pass of 2026-12-10, every former UNVERIFIED item and every re-read [S] item carries one of `✔ verified 2026-12-10 (URL)`, `✘ corrected: … (URL)` or `⚠ still unverified: …`. Section 9 was re-read against the systemd 262 man pages. Summary table: "Verification pass (2026-12-10)" at the end.

Nothing here was tested on a real tailnet.

---

## 0. What changed in 2026 (most likely to be news)

| Date | Change | Source |
|---|---|---|
| 2026-12-08 | Litestream v0.5.20; the 0.5 line has had 20 point releases since v0.5.0. ✘ corrected: v0.5.0 was released 2025-09-30, not in October 2025 | [P] https://github.com/benbjohnson/litestream/releases |
| 2026-12-02/03 | Tailscale v1.106.3 (2026-12-02; "1.106.0, 1.106.1, and 1.106.2 were release candidates") under "All Platforms": "WireGuard handshakes between peers on Tailscale v1.106 or later include ML-KEM-768 (Noise IKhfs)". No configuration; silent fallback to classical if either peer is older. ✘ corrected detail: the `hybrid-pq` label in `tailscale status --verbose` and `"Protocol": "wg-v1-ts-pqh-v1"` in `--json` arrived in v1.106.4 (2026-12-03), not 1.106.3 | [P] https://tailscale.com/changelog , https://tailscale.com/blog/pqc-key-exchange (2026-12-03), https://tailscale.com/docs/concepts/post-quantum-cryptography (validated 2026-12-03) |
| 2026-12-03 | rustls 0.23.48: the aws-lc-rs provider prefers X25519MLKEM768 "regardless of crate features"; the `ring` provider is deprecated because it "does not support post-quantum algorithms" | [P] https://github.com/rustls/rustls/releases |
| 2026-12-03 | Let's Encrypt aims to make ML-DSA Merkle Tree Certificates GA "in early February 2027" and recommends ECDSA P-384 for new certificates (Tailscale requests P-256) | [P] https://letsencrypt.org/2026/12/03/crypto-algorithms.html |
| 2026-12-01 | age v1.4.0 "post-quantum by default": `age-keygen` defaults to PQ keys and `age` warns on legacy X25519 keys. rage v0.13.0 (same day) adds native `age1pq1` recipients, the same default and `AGE_PQC_REQUIRED`. ✔ verified 2026-12-10 | [P] https://github.com/FiloSottile/age/releases/tag/v1.4.0 , https://github.com/str4d/rage/releases/tag/v0.13.0 , https://age-encryption.org/pq-warning |
| unreleased | Headscale 0.30 (main branch): "`tailscale cert` and HTTPS with `tailscale serve` now work", with your own public domain and a built-in DNS-01 provider; minimum client v1.86.0. Header still "202x-xx-xx" on 2026-12-10. ✔ verified 2026-12-10 | [P] https://raw.githubusercontent.com/juanfont/headscale/main/CHANGELOG.md |
| 2026-10-28 | "Tailworm" report; Tailscale v1.104.4 fixes TS-2026-014 to -017 (Tailscale SSH and Serve). 19 security bulletins in 2026 (TS-2026-001 to -019): six in Tailscale SSH, five in Serve/Services, two in the Kubernetes API-server proxy. ✔ verified 2026-12-10 | [P] https://tailscale.com/blog/tailscale-ssh-findings-fixes , https://tailscale.com/security-bulletins |
| 2026-10-19 | MagicRoute (beta) route selection, Premium and Enterprise only; Personal stays on active-passive failover | [P] https://tailscale.com/docs/features/route-selection |
| 2026-10-07 | Tailscale Serve on Linux binds its listeners to the Tailscale interface from client v1.104.1. ✘ corrected: the changelog mentions it only inside the Kubernetes Operator v1.104.1 entry of 2026-10-13; the knob is absent at v1.102.5 and present at v1.104.1. `TS_SERVE_ALLOW_ALL_INTERFACES` re-exposes Serve; the source says it "is set only by the Kubernetes operator's experimental cluster-traffic ingress feature" | [P] https://tailscale.com/changelog , https://github.com/tailscale/tailscale/blob/v1.106.4/ipn/ipnlocal/serve.go |
| 2026-10-06 | Declarative node sharing (alpha). Its doc: "Tailnet services and exit nodes are not currently supported to be shared" | [P] https://tailscale.com/docs/features/declarative-node-sharing |
| 2026-08-31 | Conscrypt 2.7.0 (unbundled `conscrypt-android`): "TLS uses X25519MLKEM768 by default" | [P] https://github.com/google/conscrypt/releases |
| 2026-08-03 | Serve certificates on idle servers renew proactively; `tailscale service list` added (v1.102.1) | [P] changelog |
| 2026-06-17 | Headscale 0.29.0 supports grants, `nodeAttrs`, policy tests. Stable is 0.29.8 (2026-11-26). ✔ verified 2026-12-10 | [P] https://github.com/juanfont/headscale/releases |
| 2026-05-13 | Let's Encrypt opt-in 45-day `tlsserver` profile; the default `classic` profile drops to 64 days on 2027-02-10 (authorization reuse 10 days) and to 45 days on 2028-02-16. ✔ verified 2026-12-10 | [P] https://letsencrypt.org/2025/12/02/from-90-to-45.html , https://letsencrypt.org/2026/10/07/64-day-certs.html |
| 2026-04-15 | Official Rust library `tailscale-rs` announced as an "experimental preview (do not use it in production yet!)"; v0.7.1 on 2026-11-06; repo description "preview, experimental". ✔ verified 2026-12-10 | [P] https://tailscale.com/blog/tailscale-rs-rust-tsnet-library-preview , https://github.com/tailscale/tailscale-rs |
| 2026-04-08 | Free Personal plan: "up to six free users instead of the previous three users", unlimited user devices, 50 tagged resources. ✔ verified 2026-12-10 | [P] https://tailscale.com/changelog , https://tailscale.com/pricing |
| 2026-02-18 | Peer Relays GA (self-hosted relays inside the tailnet) | [P] changelog |
| 2026-01-27 / 02-19 | Tailscale Services GA. The changelog lists "Tailscale Services GA" on 2026-01-27; the announcement post is dated 2026-02-19. The post: "available on all plans. Every Tailscale user, including our Personal users, can create up to 10 services". ✔ verified 2026-12-10 (both dates are primary: release vs. announcement) | [P] changelog; [P] https://tailscale.com/blog/services-ga |

---

## 1. Serving a service on a tailnet

| Option | TLS | How the server learns the caller | Failure modes and notes |
|---|---|---|---|
| **(a) Bind to `tailscale0` / 100.x** | None from Tailscale. Either run `tailscale cert` and renew it yourself, or use your own CA | LocalAPI `whois` on the peer address | Start-up ordering (interface must exist); no browser-trusted HTTPS unless you add certs; identity needs the socket |
| **(b) `tailscale serve`** | tailscaled terminates HTTPS with a Let's Encrypt cert for `host.tailnet.ts.net`, auto-renewed | Headers `Tailscale-User-Login`, `-Name`, `-Profile-Pic`; optional `Tailscale-App-Capabilities` (v1.92+) | Backend must listen on localhost only or headers can be spoofed; headers are empty for tagged callers; five Serve/Services bulletins in 2026 |
| **(b') Serve TCP modes** | `--tcp` forwards raw TCP (app does its own TLS); `--tls-terminated-tcp` terminates TLS | `--proxy-protocol=2` passes the source address, then `whois` | Lets the app keep its own TLS identity |
| **(c) Tailscale Services (`svc:`)** | Same as Serve, cert for `service.tailnet.ts.net` on each host | Same as Serve (L7) or `whois` (L4) | Hosts must be tagged; admin approval or `autoApprovers`; TCP only (UDP only through Linux layer-3 endpoints); active-passive failover is the default and the only mode on Personal; cannot be shared to other tailnets |
| **(d) Embedding** | `tsnet` (Go) has `ListenTLS` and Services support | `tsnet` `WhoIs` in-process | Go only. `libtailscale` (C) and `tailscale-rs` are not ready for this use (below) |
| **(e) Docker sidecar** | tailscaled container with `TS_SERVE_CONFIG`, i.e. Serve | Same as Serve | State volume must persist; health endpoints `/livez`, `/readyz` since 1.106.3 |
| **(f) Kubernetes operator** | Ingress / ProxyGroup, Let's Encrypt | Same as Serve | Overkill for home; two impersonation bulletins in 2026 (TS-2026-018, -019) |

Sources [P]: https://tailscale.com/docs/features/tailscale-serve , https://tailscale.com/docs/reference/tailscale-cli/serve , https://tailscale.com/docs/features/tailscale-services , https://tailscale.com/docs/features/containers/docker , https://tailscale.com/docs/features/tsnet .

**Serve details that matter.**

- Serve strips incoming identity headers and adds its own. The docs say to have the backend listen on localhost only. Identity headers "are not populated for traffic originating from tagged devices", and they are populated for users of other tailnets who accepted a share of the node.
- Serve can proxy to a Unix socket; configuring that requires root (tightened by TS-2026-005 and TS-2026-016). A vault server listening only on a Unix socket has no TCP listener at all.
- "Tailscale Funnel is enabled by default" in the default policy. Remove the `funnel` node attribute from the policy so the vault cannot be published by one mistaken command.
- 2026 Serve bulletins: TS-2026-005 (Unix socket targets not root-restricted), -007 (Service hosts accepted traffic on unadvertised ports and forwarded it to loopback listeners), -008 (one malformed request pins a CPU core), -016 (Serve could reach the tailscaled LocalAPI socket), -017 (app-capability header values leaked between mounts over HTTP/2). All are fixed, but they show that the proxy headers should not be the only authentication.

**Tailscale Services.**

- A Service has a MagicDNS name, a virtual IP (TailVIP) and one or more tagged hosts. Hosts are set up with `tailscale serve --service=svc:vault --https=443 127.0.0.1:8080` and approved by an admin or by `autoApprovers.services`.
- Grants can use `svc:vault` as destination.
- Route selection on all plans is **active-passive failover**: the host that joined first serves; if it goes offline the next-oldest takes over. The route-selection page says failover "can take about 15 seconds" after `tailscale down` and "longer after a network partition or if you disable a network interface another way". Regional routing and MagicRoute (beta) need Premium or Enterprise. ✔ verified 2026-12-10 (https://tailscale.com/docs/features/route-selection ). Failover after a host *crash* or power loss: ⚠ still unverified: no figure on the route-selection, high-availability or MagicRoute pages.
- Limits: TCP only, no outgoing connections from the VIP, clients need v1.94+ to use VIPs without `--accept-routes`.
- Sharing to another tailnet: ✔ verified 2026-12-10: not supported. The declarative node sharing doc says "Tailnet services and exit nodes are not currently supported to be shared" (https://tailscale.com/docs/features/declarative-node-sharing ); link-based sharing shares individual machines only (https://tailscale.com/docs/features/sharing ). A user of another tailnet could get a share of one host machine and its FQDN, but not the `svc:` name or failover. Invite household members into the tailnet instead.

**Embedding from Rust.**

- `tailscale-rs` (official, BSD-3, crate `tailscale` 0.7.1, 2026-11-06). Its README lists as unsupported: HTTPS certificates, Serve, Services, application capabilities, Tailnet Lock, MagicDNS, Android, node sharing. ✔ verified 2026-12-10 (https://tailscale.com/blog/tailscale-rs-rust-tsnet-library-preview ): "do not use it in production yet!" and "The code hasn't been externally audited yet". It does not implement the v1.106 hybrid PQ handshake yet (open issues tailscale/tailscale-rs #529 "initial post-quantum migration", #531, #532, #539), so a tailscale-rs node would fall back to classical WireGuard. Conclusion: no production-grade official Rust tsnet in December 2026.
- `libtailscale` (official C library, Go underneath). Community Rust wrappers exist (`libtailscale` 0.2.2, `rsnet` 0.2.0, `tsnet` 0.1.0 from 2023) with low download counts. TS-2026-012 was a libtailscale bug that returned the wrong peer address for a connection, which is exactly the identity primitive a vault would rely on.
- Recommendation: do not embed. Run stock `tailscaled` next to the Rust binary.

**LocalAPI `whois` from Rust.**

- Endpoint: `GET /localapi/v0/whois?addr=<ip:port>` on `/var/run/tailscale/tailscaled.sock`. The handler needs only read permission and returns node, user profile and the peer capability map (source read at tag v1.106.4: https://github.com/tailscale/tailscale/blob/v1.106.4/ipn/localapi/localapi.go ).
- Crate: `tailscale-localapi` 0.6.0 (2026-07-19), third party, covers status, cert and whois over the Unix socket (https://crates.io/crates/tailscale-localapi ). It is small enough to vendor or reimplement.
- The Go client package states that methods without an explicit maturity note "should be assumed to be unstable" (https://github.com/tailscale/tailscale/blob/v1.106.4/client/local/local.go ). Treat whois as a versioned external dependency with a contract test.

---

## 2. HTTPS on ts.net

**Issuance** [P] https://tailscale.com/docs/how-to/set-up-https-certificates and source `feature/acme/cert.go` at v1.106.4:

- The node creates its own ACME account and an ECDSA P-256 certificate key locally. Tailscale's control plane publishes the DNS-01 TXT record under `ts.net`. Docs: the cert key and ACME account key "are generated and stored locally on your machine and Tailscale never sees them".
- Serve renews automatically: it asks Let's Encrypt for renewal information (ARI) and falls back to renewing at two thirds of the lifetime. The shorter Let's Encrypt lifetimes therefore need no action with Serve. ✔ verified 2026-12-10 in source (`domainRenewalTimeByARI`, fallback `certLifetime * 2 / 3`, key `ecdsa.GenerateKey(elliptic.P256(), …)`; https://github.com/tailscale/tailscale/blob/v1.106.4/feature/acme/cert.go ).
- Lifetime: Tailscale's doc still says "Let's Encrypt have a 90 day expiry". The ACME code at v1.106.4 names no ACME profile (inference from source: no `profile` in `feature/acme/cert.go`), so it should get Let's Encrypt's default `classic` profile: 90 days today, 64 days from 2027-02-10, 45 days from 2028-02-16 (https://letsencrypt.org/2026/10/07/64-day-certs.html ).
- `tailscale cert` writes files and "you are responsible for renewing"; this needs a timer.

**What this trust model means.** Tailscale controls DNS for `ts.net`. It never has your private key, but whoever controls the control plane's DNS could obtain a *different* valid certificate for your hostname. That would be visible in Certificate Transparency logs. This is the main reason to pin a server identity above TLS (section 12).

**Certificate Transparency.**

- Enabling HTTPS requires acknowledging that "machine names and your tailnet DNS name will be published on a public ledger". Only machines that request a cert appear.
- New tailnets already get an opaque name `tail<hex>.ts.net`; a random word pair can be chosen instead. After a random name has been used for certificates it cannot be re-rolled [P] https://tailscale.com/docs/concepts/tailnet-name .
- Mitigation: neutral machine or service name (not "vault" or "passwords"), keep the opaque tailnet name. With Services the published name is the service name.

**Rate limits.** `ts.net` is on the Public Suffix List (checked in the list file), so each tailnet counts as its own registered domain. Tailscale's doc warns: "you may find yourself waiting 34 hours until you can try again". ✔ verified 2026-12-10 (PSL entry under "Tailscale Inc." in https://publicsuffix.org/list/public_suffix_list.dat ; quote in https://tailscale.com/docs/how-to/set-up-https-certificates ). Renewals are exempt from Let's Encrypt's rate limits; new orders after lost state are not (https://letsencrypt.org/2026/02/24/rate-limits-45-day-certs.html ). Risk cases: containers that lose state and re-request on every start, and reinstall loops. Persist tailscaled state.

**Offline behaviour** [P] https://tailscale.com/docs/reference/coordination-server-down :

- Existing nodes keep talking; keys and policy are cached. No new nodes, no policy changes, no key refresh, no revocation.
- Renewal needs the control plane and Let's Encrypt. Inference: a full outage only breaks HTTPS if it outlasts the remaining third of the certificate lifetime (about 30 days today, about 21 days with 64-day certificates from 2027-02-10, about 15 days with 45-day certificates from 2028-02-16).
- If the home site loses internet, LAN clients can still reach the server over the tailnet using cached state (inference from the same page; not tested).

**Hybrid PQ in Serve's TLS.** ✔ verified 2026-12-10 by re-reading the source. This is still an inference from source: Tailscale does not document it, and it was not tested on a tailnet.

- `serveTLSConfig` (`ipn/ipnlocal/serve.go` at v1.106.4) builds a `tls.Config` with only `GetCertificate`, `NextProtos` and a `GetConfigForClient` hook for ACME TLS-ALPN challenges. It sets no `CurvePreferences` and no `MinVersion`. The same function serves `--https` and `--tls-terminated-tcp` (https://github.com/tailscale/tailscale/blob/v1.106.4/ipn/ipnlocal/serve.go ). A code search found `CurvePreferences` only in the control-plane client, a CLI debug command and tests.
- tailscaled is built with Tailscale's Go fork. `go.mod` says `go 1.27.4` and has no `godebug` directive. `go.toolchain.rev` pins tailscale/go `ee691292…`, whose `VERSION` is `go1.27.4`. `cmd/tailscaled/tailscaled.go` has no `//go:debug` line. The fork's `crypto/tls/defaults.go` enables `X25519MLKEM768` unless `GODEBUG=tlsmlkem=0`, plus `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (https://github.com/tailscale/go/blob/ee691292343f9e120054d09de48b27f42af2af6c/src/crypto/tls/defaults.go ). The fork's last own change to `crypto/tls` (2026-09-09) is about read buffers, not key-exchange groups.
- Go 1.24 release notes: X25519MLKEM768 "is enabled by default when Config.CurvePreferences is nil" (https://go.dev/doc/go1.24 ).
- So Serve should negotiate hybrid key exchange with any TLS 1.3 client that offers it. With `--tcp` (raw forwarding), TLS is the app's own. The certificate stays classical ECDSA P-256; that affects authentication, not recorded traffic. Tailscale's PQ page says so.

**Client side of that.**

- Desktop browsers: offer it (Tailscale's PQ page: "Major web browsers and service providers already use ML-KEM in their Transport Layer Security (TLS) implementations").
- Rust CLI with rustls and aws-lc-rs: ✘ corrected (https://github.com/rustls/rustls/releases ). 0.23.22 (2025-01-30) made X25519MLKEM768 available by default with aws-lc-rs, "but offered at a low algorithm negotiation priority". 0.23.27 (2025-05-05) added `prefer-post-quantum` to the default features ("Prefer post-quantum key exchange algorithms by default"). 0.23.48 (2026-12-03) prefers it "regardless of crate features", prefers P-384 for classical exchange and deprecates the `ring` provider. No PQ change is listed for 0.23.37. Pin rustls ≥ 0.23.48 with aws-lc-rs.
- Android app on the platform TLS stack: ⚠ still unverified for the platform (Mainline) Conscrypt: no Android release note found. ✔ verified 2026-12-10 for the unbundled library (https://github.com/google/conscrypt/releases ): `conscrypt-android` 2.6.0 (2026-07-08) "supports X25519MLKEM768 and MLKEM1024" for TLS; 2.7.0 (2026-08-31): "TLS uses X25519MLKEM768 by default"; 2.9.0 (2026-11-04) adds `Conscrypt.getGroupName(SSLSocket)` to read the negotiated group; latest is 2.10.0 (2026-11-23). Plan: bundle `conscrypt-android` ≥ 2.9.0 as the first security provider, or use rustls with aws-lc-rs through JNI.

**Alternatives.** Own private CA with MagicDNS names (works with Headscale and plain WireGuard; needs a trust anchor installed on every client, which is painful for browser extensions), or raw TCP forwarding with an application-held key and pinning.

---

## 3. Access control and trust

**Grants.** Tailscale's comparison page says "Grants are the recommended approach for all new tailnets"; ACLs remain supported but get no new features [P] https://tailscale.com/docs/reference/grants-vs-acls . Sketch:

```jsonc
{
  "tagOwners": { "tag:vault": ["autogroup:admin"] },
  "autoApprovers": { "services": { "svc:vault": ["tag:vault"] } },
  "grants": [
    { "src": ["group:family"], "dst": ["svc:vault"], "ip": ["tcp:443"],
      "app": { "example.org/cap/vault": [{ "role": "user" }] } },
    { "src": ["tag:vault"], "dst": ["tag:vault"], "ip": ["tcp:22", "tcp:8443"] }
  ]
}
```

- **App capabilities** use a `domain/path` name you control; the server reads them via `tailscale whois`, LocalAPI, the Serve header (`--accept-app-caps`) or tsnet [P] https://tailscale.com/docs/features/access-control/grants/grants-app-capabilities . Use them only as an extra gate.
- **Tags.** Tag the server; tagging removes the user identity and disables key expiry by default (untagged default is 180 days) [P] https://tailscale.com/docs/features/tags , https://tailscale.com/docs/features/access-control/key-expiry . Service hosts must be tagged.
- **Device posture.** Default attributes (OS, Tailscale version) on all plans; custom attributes need Premium or Enterprise [P] https://tailscale.com/docs/features/device-posture . A useful rule: require client v1.106+ to reach the vault, which makes the hybrid handshake available on both ends (the control plane still decides per peer; section 6).
- **Family.** Inviting users (up to 6 free) gives full policy control. Sharing a node gives another tailnet's user access to one machine, quarantined, FQDN only, with tags and groups stripped [P] https://tailscale.com/docs/reference/inviting-vs-sharing , https://tailscale.com/docs/features/sharing . Prefer inviting for a household.
- **Admin access.** Tailscale SSH had six bulletins in 2026 (TS-2026-004, -006, -009, -010, -014, -015). For a vault host, plain OpenSSH bound to the tailnet address is the more conservative choice; if Tailscale SSH is used, use check mode and set `TS_SSH_DISABLE_FORWARDING=1` (named in the Headscale 0.29.7 notes).

**What you must trust Tailscale Inc. for** [P] https://tailscale.com/docs/features/tailnet-lock , https://tailscale.com/docs/concepts/tailscale-encryption :

- The control plane distributes node public keys and policy. Docs: it "can add and remove nodes from a tailnet"; a malicious control plane that inserted a node "could send or receive traffic to your existing nodes in plaintext".
- DERP relays "never access your unencrypted data"; they see metadata (who talks to whom, when, how much).
- The control plane holds device metadata (IPs, OS, versions, names).
- It controls `ts.net` DNS (certificate mis-issuance risk above).
- Client binaries and auto-update.

**Tailnet Lock** changes the first point: new node keys need a signature from a signing node you control, so "even if Tailscale were malicious or Tailscale infrastructure hacked, attackers can't send or receive traffic in your tailnet". Cost:

- At least two signing nodes; ten disablement secrets shown once ("If you lose your disablement secrets ... the tailnet cannot be recovered").
- Every new device must be signed from a Linux, macOS, Windows or iOS signing node. Android cannot sign.
- Mutually exclusive with device approval. Shared-in nodes also need signing.
- Trust on first use; signatures are Ed25519, not post-quantum.
- It does not cover policy changes, DNS or certificates.
- Available on Personal and Enterprise plans.

Recommended for a vault tailnet, with signing nodes being the admin laptop plus one server.

---

## 4. Headscale and other overlays

- **Version:** 0.29.8 (2026-11-26); minimum client v1.80.0. 0.29.7 was a security release fixing twelve scanner findings. 0.29.8 fixed interop with v1.106's hybrid handshake (peers now carry their own capability version). ✔ verified 2026-12-10 (https://github.com/juanfont/headscale/releases/tag/v0.29.8 ): before the fix, "with the wrong version, a v1.106 client could not connect to an older one", so older Headscale breaks mixed tailnets outright, not just PQ. 0.29.7 lists twelve oss-scanner IDs. 0.30 raises the minimum client to v1.86.0.
- **Supported** (features page, checked boxes) [P] https://headscale.net/stable/about/features/ : MagicDNS, split DNS, tags, ACLs, grants, node attributes, Tailscale SSH, OIDC, embedded DERP, peer relays.
- **Not supported in stable:** Serve with HTTPS and `tailscale cert` (coming in 0.30 with your own public domain and DNS-01 provider), Funnel (closed, not planned), Tailscale Services (issue #2845, milestone v0.34), Tailnet Lock (issue #1307, backlog; both still open on 2026-12-10), network flow logs. Device posture is not listed.
- **Clients:** Android ("Use an alternate server"), iOS, macOS, Windows, Linux all accept a custom control URL [P] https://tailscale.com/docs/how-to/set-up-custom-coordination-server .
- **Public endpoint:** yes. Requirements page: "A server with a public IP address", HTTPS on 443, UDP 3478 if the embedded DERP is used [P] https://headscale.net/stable/setup/requirements/ . This means either opening a port at home or renting a small VPS, which then becomes the control plane you trust without Tailnet Lock.
- **Operations:** single tailnet, SQLite recommended, upgrades one minor version at a time, CLI redesign and API removal coming in 0.30. Maintainers describe the audience as "self-hosters and hobbyists" [P] https://headscale.net/stable/about/faq/ .

**Others, only for the "not Tailscale-only" question** (from READMEs only):

- NetBird (v0.85.0, 2026-12-07): open source control plane, self-hosting needs a public domain and VM with ports 80, 443 and UDP 3478; advertises Rosenpass-based quantum resistance.
- Nebula (v1.12.0): own certificate authority plus at least one lighthouse with a routable address; Android and iOS apps exist.
- Plain WireGuard: static keys, optional pre-shared key as a PQ measure, no identity service.

**Design consequence.** The portable common denominator is "an HTTPS or TCP endpoint on a private address, reached by URL". Everything Tailscale-specific (whois, identity headers, app capabilities, Services) must be optional.

---

## 5. Clients on the tailnet

**Android.**

- "There's only one active service per user or profile. Starting a new service automatically stops an active service" [P] https://developer.android.com/develop/connectivity/vpn . Users of a commercial VPN cannot have both; a work profile has its own VPN slot.
- Always-on VPN exists since Android 7; "Block connections without VPN" is optional. Tailscale offers per-app split tunnelling; if the vault app is excluded it cannot reach the server.
- Battery: Tailscale's own page says "Draining of mobile device batteries is a known issue (#3363)", most often with an exit node [P] https://tailscale.com/docs/reference/troubleshooting/mobile/battery-drains .
- Private DNS: ✘ corrected (https://github.com/tailscale/tailscale/issues/915 ). Issue #915 "Tailscale breaks DNS-over-TLS on Android" was closed as not planned on 2024-10-08 (127 comments, last activity 2026-02-27). The report says that with a specific Private DNS server set, "enabling tailscale will stop all DNS requests", not only MagicDNS names. Tailscale's closing comment: "Tailscale is unable to disambiguate between DNS and other traffic", with planned "health warnings flagging that Tailscale and private DNS are not interoperable". No Tailscale KB page covers this (searched 2026-12-10). Feature request #17655 is open (last updated 2026-10-24).
- Detecting the tailnet from another app: there is no public Tailscale API for third-party apps. ✔ verified 2026-12-10: `NetworkCapabilities.TRANSPORT_VPN` "Indicates this network uses a VPN transport" (any VPN, not Tailscale specifically; https://developer.android.com/reference/android/net/NetworkCapabilities ); after that, probe the server. The Tailscale app exports `IPNReceiver` for the `com.tailscale.ipn.CONNECT_VPN` and `DISCONNECT_VPN` broadcasts (manifest on `main`, https://github.com/tailscale/tailscale-android ), but issue tailscale/tailscale#14148 "Android intent not reliable" is open. Launcher shortcuts arrived in 1.106.3. The reliable check is an application-level health probe with a clear error taxonomy.

**Browser extension.**

- `https://host.tailnet.ts.net` has a publicly trusted certificate, so there is no mixed-content or trust problem. Plain `http://100.x` would be a problem for pages and WebCrypto.
- `ts.net` is not on the HSTS preload list (hstspreload.org status "unknown", checked). The server should send HSTS itself.
- Firefox DoH: ✘ corrected (https://bugzilla.mozilla.org/show_bug.cgi?id=2058229 , status NEW, last change 2026-12-03). Title: "DoH Max Protection no longer resolves private tailnet domains (.ts.net)". The reporter traced it to the settings redesign (bug 1971428): in Custom mode, "Always warn me if secure DNS isn't available" is now checked by default, so Firefox no longer falls back to system DNS (MagicDNS). Firefox for Android is affected too and has no such checkbox. Mozilla's reply: the change is intended for security, and users can untick the box. Workaround on desktop: untick that box, or use Default or Increased Protection. On Android: use Increased Protection. No Tailscale KB covers this.

**Names and TLS.**

- Certificates exist only for the FQDN. Docs: "You cannot obtain an HTTPS URL to go to a bare hostname".
- Short names and 100.x addresses work only for plain HTTP or with a private CA or pinning.
- Shared nodes are reachable only by FQDN.
- Clients should store the FQDN and treat a renamed tailnet as a new server.

---

## 6. Post-quantum status of the transport

- Until v1.106, Tailscale's WireGuard handshakes were classical; recorded traffic from before the upgrade (or with any older peer) stays exposed to "harvest now, decrypt later".
- From v1.106: "The handshake adds an ephemeral ML-KEM-768 key exchange to WireGuard's X25519 key exchange, and both contribute to the session keys". It is automatic when both devices run v1.106 or later; "If either device doesn't support the hybrid handshake ... the two devices use the standard WireGuard handshake". The changelog lists it under "All Platforms"; Tailscale uses its own WireGuard implementation everywhere. Check with `tailscale status --verbose` (label `hybrid-pq`) or `--json` (`"Protocol": "wg-v1-ts-pqh-v1"`). ✔ verified 2026-12-10 (https://tailscale.com/docs/concepts/post-quantum-cryptography , https://tailscale.com/changelog ). ✘ corrected detail: the status label and JSON field shipped in v1.106.4 (2026-12-03), one day after the handshake (v1.106.3).
- Still classical, per Tailscale's PQ page (validated 2026-12-03): the control-plane connection ("a Noise-based protocol with classical X25519 key exchange. Tailscale is working on adding post-quantum key exchange"), signatures including Tailnet Lock (Ed25519), and HTTPS certificates (ECDSA P-256). There is no WireGuard pre-shared key ("you can't configure one"). ✔ verified 2026-12-10.
- DERP is not mentioned on the PQ page. DERP relays forward WireGuard packets end to end, so relayed traffic gets the same hybrid handshake (inference). On `main`, commit 35f4a6e55 (2026-12-04, not in a release) makes the control-plane client prefer a PQ or P-384 outer HTTPS connection; the inner Noise handshake stays X25519 (source read).
- **Downgrade path (inference, not documented by Tailscale).** Headscale 0.29.8's notes say v1.106 clients use each peer's capability version from the network map "to pick per-peer features such as hybrid WireGuard handshakes". The network map comes from the control plane, so a buggy or malicious control plane can make peers fall back to classical without notice. Tailnet Lock signs node keys, not capability versions. The vault server should read the `Protocol` field for its peers from LocalAPI status and report classical sessions.
- Headscale needs 0.29.8+ for mixed-version tailnets with 1.106; older versions break connectivity between v1.106 and older clients. ✔ verified 2026-12-10.
- Embedded nodes: `tailscale-rs` 0.7.1 does not implement the hybrid handshake yet (open issues #529, #531, #532, #539 in tailscale/tailscale-rs). tsnet and libtailscale share the Go code, so builds against ≥ 1.106 should have it (inference, not checked).
- Context: the Tailscale post (2026-12-03) cites an NSA advisory of 2026-12-02 urging faster migration; age's maintainer cites revised quantum timelines; Let's Encrypt (2026-12-03) aims for ML-DSA Merkle Tree Certificates in early February 2027. I did not read the NSA text itself.

**Compensating layers.** Hybrid TLS inside the tunnel (section 2: Serve should negotiate X25519MLKEM768 with clients that offer it; inference from source) and, most important, application-layer end-to-end encryption of vault records, so the transport only protects metadata and authentication traffic. Whether that application layer is itself post-quantum is outside this report.

---

## 7. Redundant home hosting for a Rust + SQLite service (1–5 users)

| Option | Status December 2026 | Loss window / recovery | Complexity | Verdict |
|---|---|---|---|---|
| (a) One node, frequent encrypted off-host backups | Always available | Backup interval / manual restore | Lowest | Baseline |
| (b) SQLite + Litestream | v0.5.20 (2026-12-08). 0.5 changed the format (LTX files, compaction levels, no generations), dropped CGO, allows **one replica destination per database** ("Each database now supports only a single replica"), and has **no client-side encryption** (an `age:` block is rejected since v0.5.1). ✘ corrected: it *can* restore 0.3 backups since v0.5.7 ("automatically detects and restores from v0.3.x format backups"), except age-encrypted ones. Targets: S3-compatible, SFTP, file, NATS, WebDAV, GCS, Azure, Alibaba OSS. `restore -f` "Continuously restores new data"; the copy "should only be opened in read-only mode". The read-only VFS "remains experimental" | Seconds (asynchronous) / minutes; a warm standby is possible with follow mode | Low to medium | Best fit for two nodes |
| (c) LiteFS | Last release v0.5.14 (April 2025); README says beta; Fly docs say it is "outside our scope of support" | n/a | FUSE, leases | Avoid |
| (d) rqlite / dqlite / Turso / cr-sqlite | rqlite v10.9.1 (active, Raft, HTTP API, needs 3 nodes for quorum); dqlite v1.18.8 (C library); Turso Rust rewrite at v0.9.0 pre-releases; libsql-server last release February 2025; cr-sqlite last release January 2024 | None with quorum | High; changes the data layer | Not justified at this scale |
| (e) Postgres + streaming replication / Patroni | Mature | None to seconds | Highest (consensus store, 3 nodes) | Only if Postgres is wanted anyway |
| (f) Clients as offline-first replicas; servers sync an append-only set of encrypted records | A design choice, not a product | None for reads; writes queue | In the application, not in operations | Best structural answer |

Sources [P]: release pages of each project; https://litestream.io/how-it-works/ , https://litestream.io/reference/restore/ , https://litestream.io/guides/sftp/ , https://fly.io/docs/litefs/ ; [S] https://fly.io/blog/litestream-v050-is-here/ ; ✔ verified 2026-12-10 against https://litestream.io/reference/config/ , https://litestream.io/docs/migration/ , https://litestream.io/tips/ and the release list (LiteFS v0.5.14 of 2025-04-22, rqlite v10.9.1 of 2026-12-09, dqlite v1.18.8 of 2026-11-24 are still the latest).

**Litestream caveats.** Replication is asynchronous, so a crash can lose the last unsynced writes. One destination per database means the off-site copy must come from a second mechanism (which is good for independence). Because 0.5 does not encrypt, the replica may only go to a host you control (the standby, over the tailnet), never to a cloud bucket; off-site copies come from restic + age. It requires WAL mode and a busy timeout (tips page: "It is recommended to set this to 5 seconds"). It replicates the database file only, not attachment blobs. The release cadence in 2026 is high, so pin the version and rehearse restores after upgrades.

**What Vaultwarden users do.** ✔ verified 2026-12-10. The wiki documents backup only: the SQLite `.backup` command, the built-in `vaultwarden backup` command, attachments, sends, RSA keys and config, with "Always test restores" (https://github.com/dani-garcia/vaultwarden/wiki/Backing-up-your-vault ). The forum thread (2024–2026) shows no supported HA. A maintainer notes that websocket notifications fail with more than one instance and advises "i wouldn't bother with active-active, just setup active-passive in some way" (2026-05-01). The Helm chart's multi-replica mode leaves shared storage to the operator (https://vaultwarden.discourse.group/t/running-highly-available-vaultwarden/3285 ). The Bitwarden clients' local cache is what covers outages in practice.

**Failover on a tailnet.**

- Tailscale Services VIP: one name, active-passive, about 15 seconds after `tailscale down`. After a crash or power loss the time is not documented (⚠ still unverified: route-selection, high-availability and MagicRoute pages checked). The catch: Tailscale fails over on *node* liveness, not application health, and knows nothing about which node holds current data. The standby must not accept writes until promoted, and the old primary must drain (`tailscale serve drain`) or be fenced.
- Multiple endpoints in the client: works on every overlay, including Headscale stable.
- DNS record changes: slowest and least reliable.

**Recommendation for home scale.**

1. Build (f) into the product: clients hold a full encrypted replica and work offline; the server is a sync point.
2. Run (a) as the default deployment.
3. Offer (b) as the documented two-node recipe with **manual** promotion. A day of read-only operation is acceptable for a password vault; a split-brain is not.
4. Do not adopt consensus databases.

Honest complexity note: every automatic failover scheme for a single-writer SQLite needs fencing, and a home with two machines has no third vote.

---

## 8. Backups

- **Tools.** restic v0.20.0 (2026-11-19), kopia v0.23.1 (2026-06-16) (both ✔ latest on 2026-12-10), borg 1.4.x stable with 2.0 still beta. All do client-side encrypted, deduplicated snapshots; restic and kopia speak S3 and SFTP directly, so another tailnet node or MinIO works as a target.
- **Consistent snapshot first.** Use the SQLite online backup or `VACUUM INTO`, then hand the copy to the backup tool. Never copy a live database file.
- **age.** Native PQ recipients since v1.3.0 (2025-12-27): hybrid ML-KEM-768 + X25519, recipients `age1pq1…` (about 2000 characters), identities `AGE-SECRET-KEY-PQ-1…`. Since v1.4.0 this is the default and legacy keys produce a warning; "Future versions of age and rage will block encrypting with legacy non-PQ keys". ✘ corrected: `AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT` blocks encryption to legacy keys (the announced future default). `YES` also rejects decrypting files with classic stanzas, which would break restores of old backups (https://age-encryption.org/pq-warning , rage v0.13.0 notes). ✔ A file cannot mix PQ and classic recipients (age.go: "can't mix post-quantum and classic recipients"). Passphrase mode is already PQ-safe. SSH-key recipients and older hardware-plugin recipients are not. rage (Rust) has the same from v0.13.0, so the `age` crate is usable in the server. That crate gates classic keys behind the `legacy` and `legacy-decrypt` features, "Default-enabled in this release". Build the server with `default-features = false` plus only the features it needs, so it cannot encrypt to a legacy key (✔ verified 2026-12-10, https://github.com/str4d/rage/releases/tag/v0.13.0 ). Hardware keys: `age-plugin-yubikey` 0.6.0 can generate hybrid PQ keys (pq-warning page).
- **Note on the tools' own encryption.** restic, borg and kopia use symmetric encryption derived from a password, which is not affected by the key-exchange problem (inference; I did not check each tool's key hierarchy).
- **3-2-1 at home.** Live data on the server; second copy on another machine in the house (Litestream replica or restic repo); third copy off-site (cloud object storage or a relative's NAS over the tailnet), plus an occasional offline copy. Use append-only or object-lock credentials so a compromised server cannot delete history.
- **Restore drills.** Scheduled restore into a scratch instance that opens the database and checks record counts and a canary item; alert when the newest restorable snapshot is too old.
- **What to back up besides the database:** attachment blobs, server identity and signing keys, configuration, the Litestream/restic credentials, the age identity (offline, on paper), Tailnet Lock disablement secrets, and the policy file. Not needed: tailscaled state (re-enrol the node; remember the certificate rate limit) and caches.

---

## 9. Hardening the home server

Re-read on 2026-12-10 against the systemd 262 man pages ("latest" on freedesktop.org), the Clevis README and the Raspberry Pi documentation. Statements marked as inference do not come from those pages.

- **systemd sandboxing.** ✔ verified 2026-12-10 (https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html , https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html ). All planned directives exist and are current: `DynamicUser=` (or a dedicated user), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernel*=`, `RestrictAddressFamilies=AF_UNIX`, `SystemCallFilter=@system-service` (the man page's "relatively safe basic choice", together with `SystemCallErrorNumber=EPERM`), `SystemCallArchitectures=native`, `MemoryDenyWriteExecute=yes`, `CapabilityBoundingSet=` (empty string: "the bounding set is reset to the empty capability set"), `IPAddressDeny=any`, `StateDirectory=`, `RuntimeDirectory=`, `LoadCredential=` / `LoadCredentialEncrypted=`. Check with `systemd-analyze security`. Interactions:
  - `DynamicUser=yes` already implies `ProtectSystem=strict`, `ProtectHome=read-only`, `NoNewPrivileges=`, `RestrictSUIDSGID=`, `RemoveIPC=` and `PrivateTmp=disconnected`. Keep `ProtectHome=yes` explicitly, since it is stricter. Write only to `StateDirectory=` and `RuntimeDirectory=`, because dynamic UIDs are recycled. Put the Unix socket in `RuntimeDirectory=`; tailscaled runs as root and can still connect to it.
  - `RestrictAddressFamilies=AF_UNIX` "restricts access to the socket(2) system call only"; sockets from socket activation, `socketpair()` and io_uring are not affected, so combine it with `SystemCallFilter=`. If the vault must reach anything over IP (ntfy for UnifiedPush, DNS, an SMTP relay), add `AF_INET AF_INET6` and narrow the targets with `IPAddressAllow=`.
  - `IPAddressDeny=any` filters only "IP packets sent and received over AF_INET and AF_INET6 sockets", so a Unix socket behind `tailscale serve` is unaffected. If the vault listens on `127.0.0.1:<port>` instead, add `IPAddressAllow=localhost`. It needs eBPF cgroup support; without it the setting has "no effect", silently.
  - `MemoryDenyWriteExecute=yes` "is incompatible with programs and libraries that generate program code dynamically at runtime, including JIT execution engines". A plain Rust binary with SQLite is fine; an embedded WebAssembly runtime or JIT regex engine would not be. The man page recommends combining it with `SystemCallArchitectures=native` and closing writable non-`noexec` paths and `memfd_create`.
  - `LoadCredential=` data is read-only, "backed by non-swappable memory" where possible, and readable only by the unit's user. `systemd-creds encrypt` with the default `--with-key=auto` binds to TPM2 plus the host key `/var/lib/systemd/credential.secret` when a TPM2 exists, otherwise to the host key alone (https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html ).
- **Containers.** Rootless Podman or a distroless/scratch image with a static Rust binary, read-only root filesystem, no added capabilities. A sidecar tailscaled needs `NET_ADMIN` or userspace mode. ⚠ still unverified: standard practice, not re-read on 2026-12-10.
- **Listening.** Serve on Linux binds only to the Tailscale interface from v1.104.1 (✔ verified in source, section 0). The app should bind to a Unix socket or 127.0.0.1. A host firewall that allows inbound only on `tailscale0` is a second layer (Tailscale has a UFW guide: https://tailscale.com/docs/how-to/secure-ubuntu-server-with-ufw ).
- **Tailscale node state.** On Linux, state encryption with a TPM is opt-in via `tailscaled --encrypt-state` (v1.86+; default-on was reverted in 1.92.5) [P] https://tailscale.com/docs/features/secure-node-state-storage . It makes cloning the node from a stolen disk harder. It needs a TPM, so it is not available on a Raspberry Pi (below).
- **Disk encryption and unattended boot.** ✔ verified 2026-12-10 (https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html , https://github.com/latchset/clevis ):
  - `systemd-cryptenroll --tpm2-device=auto` binds a LUKS2 key slot to TPM2 PCRs. The man page suggests PCRs 7, 11 and 14 rather than 0 and 2, so that firmware updates do not lock you out. A TPM2-only slot boots unattended and protects a removed disk, but not a stolen whole machine.
  - `--tpm2-with-pin=yes` adds a PIN that is "hardened with Argon2id", "making the TPM a second factor". It defeats unattended boot.
  - Clevis (v25, 2026-11-18) supports Tang, TPM2 and Shamir secret sharing, so "Tang AND TPM2" (unlock only on the home network and only on this machine) is possible. Tang protects against whole-machine theft but needs a second always-on device on the LAN.
  - A typed passphrase is strongest and blocks recovery after power loss.
  - **Raspberry Pi:** "Raspberry Pi computers do not have a hardware protected key store" (https://www.raspberrypi.com/documentation/computers/raspberry-pi.html ). TPM2 unlock, TPM-bound `systemd-creds` and `tailscaled --encrypt-state` are therefore unavailable on a stock Pi 5; use Clevis + Tang or a passphrase there.
  - Since vault records are end-to-end encrypted, disk encryption mainly protects metadata, server keys and tailnet credentials.
- **Updates.** Unattended OS security updates; Tailscale auto-update on. The 2026 bulletin count (19) makes staying current on tailscaled a real requirement.
- **Logging.** No request bodies, tokens or key material; log caller node and user from whois.
- **Monitoring inside the tailnet.** Uptime Kuma (2.5.13, 2026-12-01) and ntfy (v2.38.4, 2026-12-08) or Gotify, self-hosted (versions ✔ latest on 2026-12-10). Monitor from a different machine than the vault, and alert on backup age, certificate expiry, disk health, clock offset and classical (non-PQ) peer sessions.
- **Time.** ✘ corrected (https://www.raspberrypi.com/documentation/computers/raspberry-pi.html ): "The Raspberry Pi 5 includes an RTC module". It keeps time across power loss only with an optional backup cell on the "J5 (BAT) connector"; the official part is a rechargeable lithium-manganese coin cell. Earlier Pi models have no RTC (general knowledge). Without the cell, the clock is wrong until NTP syncs, which breaks certificate and token checks. Fit the cell.
- **Hardware.** A mini PC with SSD or a NAS is the easy choice. Raspberry Pi 5: "For Raspberry Pi 5, we recommend the M.2 HAT+ or M.2 HAT+ Compact", and "With some additional configuration, you can boot from an NVMe drive" (✔ verified 2026-12-10, same page). SD-card wear under database writes and corruption on consumer SSDs without power-loss protection: ⚠ still unverified, general knowledge; the Pi pages read do not discuss it. A small UPS is still worth more than a second server.

---

## 10. Live updates on Android without Google

| Mechanism | Reality |
|---|---|
| Long-lived SSE or WebSocket while the app is in the foreground | Simple and reliable; over the tailnet it needs no extra infrastructure. Sufficient for a vault |
| WorkManager periodic sync | ✔ verified 2026-12-10: "The minimum repeat interval that can be defined is 15 minutes"; "The exact time that the worker is going to be executed depends on the constraints ... and on the optimizations performed by the system" (https://developer.android.com/develop/background-work/background-tasks/persistent/getting-started/define-work ). Good as a backstop |
| UnifiedPush with self-hosted ntfy | ✔ verified 2026-12-10: with your own server, the ntfy app "has to maintain a constant connection to the server, which consumes about 0-1% of battery in 17h of use (on my phone)" (https://docs.ntfy.sh/faq/ ). The user must install a distributor app; Android distributors listed are ntfy, Sunup, NextPush, Conversations and gCompat-UP (which goes through Google, so not FCM-free). Self-hostable push servers: ntfy, NextPush, Sunup (autopush-rs) (https://unifiedpush.org/users/distributors/ ). The ntfy quickstart says to "Grant the necessary permissions (e.g., notifications and battery optimization exemptions)". Reports of missed notifications without the exemption: ⚠ still unverified (the UnifiedPush troubleshooting page has no content; no primary source found). Over a tailnet the distributor also depends on the VPN being up |
| FCM | What Vaultwarden does through Bitwarden's relay; needs an installation ID and key from bitwarden.com/host. ✔ verified 2026-12-10: push will "**only work** on Bitwarden apps obtained from the official mobile stores"; F-Droid builds "have been built without support for Firebase Messaging" (https://github.com/dani-garcia/vaultwarden/wiki/Enabling-Mobile-Client-push-notification ) |

Recommendation: sync on app open, on unlock, on autofill and after each write; foreground stream; WorkManager backstop; UnifiedPush as an optional extra. Push payloads should carry only "something changed".

---

## 11. How others do it

- **Vaultwarden behind Tailscale** [S, community guides; ⚠ still unverified: no primary source found, not re-read on 2026-12-10]: (1) `tailscale serve` on the host in front of a localhost port; (2) Docker sidecar with a serve config file; (3) Caddy with Tailscale certificates. Recurring pitfalls: the web vault needs HTTPS; Headscale users find Serve HTTPS missing; port clashes between Serve and the container; the phone must have Tailscale connected; mobile push depends on Bitwarden's relay.
- **Immich** documents three options (VPN, Tailscale, reverse proxy) with pros and cons and warns "Never forward port 2283 directly to the internet without additional configuration". ✔ verified 2026-12-10 (https://docs.immich.app/guides/remote-access ).
- **Jellyfin** ✘ corrected (https://jellyfin.org/docs/general/post-install/networking/tailscale/ ): documents two options: clients use the 100.x address with the port ("e.g. 100.12.34.56:8096"), or a remote reverse proxy reaches the server over Tailscale and is added to "known proxies". Neither uses Serve or ts.net certificates.
- **Home Assistant's Tailscale add-on** offers a single option to publish via Serve or Funnel, a `login_server` option for Headscale, and tells users to add 127.0.0.1 as a trusted proxy [P] https://github.com/hassio-addons/app-tailscale/blob/main/tailscale/DOCS.md .

**What users expect from documentation:** a short decision table of access methods, one copy-paste Serve command, a compose file with a sidecar, a Headscale note, an explicit statement about what works when the VPN is off, and a troubleshooting list (VPN off, DNS, certificate, policy).

---

## 12. Synthesis

### Reference deployments

| | A. Minimal single node | B. Two-node home redundancy | C. Headscale variant |
|---|---|---|---|
| Components | Mini PC; `tailscaled` ≥ 1.106 on every node (tagged; state encrypted where a TPM exists); vault binary under systemd on a Unix socket; restic + age (PQ recipients) | Two tagged nodes; Tailscale Service `svc:<neutral-name>` (household invited into the tailnet, because Services cannot be shared to other tailnets); Litestream from primary to standby (SFTP over the tailnet, standby in follow mode; Litestream 0.5 does not encrypt, so only to your own host); blob sync; restic + age off-site from one node | Headscale ≥ 0.29.8 (required for v1.106 clients) on a small public VPS; vault as in A; either own domain + ACME DNS-01 certificate (built in from Headscale 0.30, unreleased; needs clients ≥ v1.86) or private CA |
| TLS terminated by | `tailscale serve` (Let's Encrypt, auto-renew) | Serve on each host, same service name | The vault binary or Caddy; no ts.net certificates in stable Headscale |
| Identity check | App login and device keys, always. Optional extra gate: whois or Serve headers and an app capability | Same; grants target `svc:` | App-level only, plus whois (works with Headscale; app capabilities via grants exist since 0.29) |
| Backup | Nightly SQLite snapshot + blobs to restic at a second location; age-PQ-encrypted export; monthly restore drill | Litestream gives seconds-level loss on site; restic off-site as independent copy | As A, plus the Headscale database and keys |
| Failure story | Server dies: clients keep working from local replicas, read-only or queued; restore on new hardware; re-enrol node | `tailscale down` on the primary: VIP moves in about 15 s. Crash: VIP failover time undocumented; **manual** promotion of the standby, then advertise; old primary stays drained until resynced | As A. VPS down: existing connections continue on cached state, no new devices |
| Trust | Tailscale control plane, reduced by Tailnet Lock; ts.net DNS for certificates; the control plane also decides per peer whether the PQ handshake is used (section 6) | Same | Your VPS and your DNS provider; no Tailnet Lock available |

### Requirements on the server

1. Listen on a Unix socket or localhost by default; never assume Tailscale is present.
2. Own authentication is mandatory. Network identity (whois, headers, capabilities) is optional and additive, behind a setting that states which proxy is trusted.
3. A long-lived **server identity key**, independent of TLS, that clients pin at enrolment and that signs sync responses. This covers ts.net mis-issuance, Headscale with a private CA, and plain HTTP on other overlays.
4. Configurable public base URL and a list of alternate endpoints handed to clients.
5. Explicit roles: primary, or read-only standby with a promote command; health endpoint that reports role, data position and backup age.
6. Built-in consistent snapshot command covering database and blobs; optional age-PQ export; documented list of files to back up.
7. Records end-to-end encrypted and versioned, so that server replication can stay simple.
8. Change stream (SSE or WebSocket) with content-free events.
9. systemd unit with sandboxing shipped (section 9; add `IPAddressAllow=localhost` if it listens on TCP); logs without secrets; metrics for certificate expiry, replication lag, backup age and the transport protocol per peer (`wg-v1-ts-pqh-v1` or classical, from LocalAPI status).
10. Send HSTS; work behind a TLS-terminating proxy and with raw TCP forwarding.
11. Crypto dependencies: rustls ≥ 0.23.48 with the aws-lc-rs provider (`ring` has no PQ key exchange); the `age` crate with PQ recipients only, built without its `legacy` feature.

### Requirements on the clients

1. Configurable server URL; **several endpoints with ordered failover**; FQDN stored.
2. Pin the server identity at first contact (QR code or fingerprint) and verify it on every sync, whatever TLS says.
3. Configurable trust anchors (system CAs by default, optional private CA or certificate pin), including on Android.
4. Offline-first: full local encrypted replica, queued writes, clear "last synced" indicator.
5. Connectivity diagnostics that tell apart: VPN off, name does not resolve (Private DNS or DoH), TCP unreachable, TLS failure, identity mismatch, authentication failure, policy denial.
6. Android: no dependency on FCM; sync on open and unlock, foreground stream, WorkManager backstop, optional UnifiedPush; documentation for single-VPN and split-tunnel limits and for the Private DNS conflict; no reliance on Tailscale's connect intents (issue #14148).
7. Browser extension: HTTPS FQDN only; documented Firefox DoH workaround (Custom mode: untick "Always warn me if secure DNS isn't available", or use Default or Increased Protection; Firefox for Android: Increased Protection).
8. Bundle a TLS stack that offers hybrid key exchange and show whether it was negotiated: rustls ≥ 0.23.48 + aws-lc-rs on desktop and CLI; on Android `conscrypt-android` ≥ 2.9.0 (`Conscrypt.getGroupName()`) or rustls via JNI, because the platform default is unverified.
9. Never treat reachability over the tailnet as proof of server authenticity.

### Open points and conflicts

Resolved on 2026-12-10: Services GA date (both dates primary: release 2026-01-27, announcement 2026-02-19); sharing Services across tailnets (not supported); the rustls version conflict; sections 9 and 10; the Immich, Jellyfin, Vaultwarden wiki/forum, Let's Encrypt, ntfy, Services and tailscale-rs pages (now read directly).

Still open:

- Failover time of a Service VIP after a host crash or power loss: Tailscale documents only "about 15 seconds" for `tailscale down` and "longer" for partitions. Measure it.
- Hybrid key exchange in Serve's TLS: confirmed by source reading only; Tailscale does not document it. Test on a real tailnet with a client that reports the group (for example `openssl s_client -groups X25519MLKEM768`, or rustls/Conscrypt `getGroupName`).
- Android platform (Mainline) Conscrypt default for X25519MLKEM768: unverified; only the unbundled library 2.7.0+ is verified.
- PQ downgrade by the control plane: inference from Headscale's notes; Tailscale has not documented how the per-peer decision is made.
- Whether Tailscale's ACME client will request P-384 (Let's Encrypt's new recommendation) or a specific ACME profile: unknown; today it requests P-256 and no profile (source inference).
- Headscale 0.30 release date: unknown; the changelog header still says "202x-xx-xx".
- Community "Vaultwarden behind Tailscale" guides, UnifiedPush missed-notification reports, SD-card wear, SSD power-loss behaviour and the container hardening bullet: no primary source read.
- Nothing here was tested on a real tailnet.

---

## Verification pass (2026-12-10)

"Before" is the grade the claim had before this pass. "Changes a recommendation?" refers to sections 1–12.

| Claim | Before | Result | Source | Changes a deployment recommendation? |
|---|---|---|---|---|
| v1.106 adds ML-KEM-768 to the WireGuard handshake between ≥ 1.106 peers, on by default, all platforms, silent classical fallback | [P] | ✔ | https://tailscale.com/changelog (v1.106.3, 2026-12-02), https://tailscale.com/docs/concepts/post-quantum-cryptography | no: confirms "all nodes ≥ 1.106" |
| `hybrid-pq` status label and `"Protocol": "wg-v1-ts-pqh-v1"` came with v1.106 | [P] | ✘ they came in v1.106.4 (2026-12-03) | https://tailscale.com/changelog | no |
| Control plane (Noise X25519), Tailnet Lock (Ed25519), certificates (ECDSA P-256) stay classical; no WireGuard PSK | [P] | ✔ (DERP not mentioned; relayed WireGuard is end to end) | https://tailscale.com/docs/concepts/post-quantum-cryptography | no |
| `tailscale serve` HTTPS negotiates X25519MLKEM768 | source inference | ✔ by source (no `CurvePreferences`; Go fork 1.27.4 default; no GODEBUG override); still untested | https://github.com/tailscale/tailscale/blob/v1.106.4/ipn/ipnlocal/serve.go , https://github.com/tailscale/go/blob/ee691292343f9e120054d09de48b27f42af2af6c/src/crypto/tls/defaults.go , https://go.dev/doc/go1.24 | no: keeps Serve as the TLS terminator; test before relying on it |
| tailscaled builds with Go 1.27.4 | [P] | ✔ (Tailscale's own Go fork, `go1.27.4`) | `go.mod`, `go.toolchain.rev` at v1.106.4; changelog v1.104.7 | no |
| Control plane picks the PQ handshake per peer (downgrade path) | new | ⚠ inference from Headscale 0.29.8 notes | https://github.com/juanfont/headscale/releases/tag/v0.29.8 | yes: server should monitor per-peer `Protocol` |
| `tailscale-rs` lacks the hybrid handshake | new | ✔ (open issues #529, #531, #532, #539) | https://github.com/tailscale/tailscale-rs/issues | yes: strengthens "do not embed" |
| Services GA 2026-01-27 vs 2026-02-19 | conflict | ✔ both primary (release vs. announcement) | changelog; https://tailscale.com/blog/services-ga | no |
| Services on all plans, 10 per user | [S] | ✔ verbatim | https://tailscale.com/blog/services-ga | no |
| Personal plan: 6 users, 50 tagged resources | [P] | ✔ | https://tailscale.com/changelog (2026-04-08), https://tailscale.com/pricing | no |
| Active-passive default; about 15 s after `tailscale down` | [P] | ✔ | https://tailscale.com/docs/features/route-selection | no |
| Failover time after a host crash | open | ⚠ not documented | route-selection, set-up-high-availability, magicroute pages | no: manual promotion already recommended |
| Services shareable to another tailnet | UNVERIFIED | ✔ answered: not supported | https://tailscale.com/docs/features/declarative-node-sharing | yes: invite the household into one tailnet |
| Services: TCP only | [P] | ✘ UDP possible through Linux layer-3 endpoints | https://tailscale.com/docs/features/tailscale-services | no |
| `tailscale-rs` v0.7.1, experimental, unaudited, no Serve/Services/certs | [S]/[P] | ✔ | https://tailscale.com/blog/tailscale-rs-rust-tsnet-library-preview , https://github.com/tailscale/tailscale-rs | no |
| Headscale 0.29.8 latest; fixes 1.106 interop | [P] | ✔ (older versions break connectivity outright) | https://github.com/juanfont/headscale/releases | no: 0.29.8 was already required |
| Headscale 0.30 unreleased; adds Serve HTTPS / `tailscale cert` | [P] | ✔ (min client v1.86.0) | https://raw.githubusercontent.com/juanfont/headscale/main/CHANGELOG.md | no |
| Headscale issues #2845 (v0.34), #1307 (backlog) | [P] | ✔ still open | GitHub issues | no |
| Litestream v0.5.20 latest | [P] | ✔ | https://github.com/benbjohnson/litestream/releases | no |
| Litestream 0.5 line began October 2025 | [P] | ✘ v0.5.0 was 2025-09-30 | same | no |
| Litestream 0.5: one replica per database | [P] | ✔ | https://litestream.io/reference/config/ | no |
| Litestream 0.5 cannot restore 0.3 backups | [P] | ✘ it can since v0.5.7, except age-encrypted ones | https://litestream.io/docs/migration/ | no |
| Litestream 0.5 has no client-side encryption | new | ✔ | https://litestream.io/reference/config/ | yes: replica only to your own host; off-site via restic + age |
| age v1.4.0 and rage v0.13.0 (2026-12-01), PQ default, `age1pq1` / `mlkem768x25519` | [P] | ✔ | FiloSottile/age and str4d/rage releases, https://age-encryption.org/pq-warning | no |
| `AGE_PQC_REQUIRED=YES` enforces PQ | [P] | ✘ `YES` also blocks decrypting classic files; use `ALLOW_ONLY_DECRYPT` | https://age-encryption.org/pq-warning , rage v0.13.0 notes | yes: backup scripts use `ALLOW_ONLY_DECRYPT` |
| PQ and classic recipients cannot be mixed | [P] | ✔ | `age.go` on main | no |
| Rust `age` crate: `legacy` features on by default | new | ✔ | https://github.com/str4d/rage/releases/tag/v0.13.0 | yes: build without `legacy` |
| 19 bulletins in 2026; 5 Serve/Services; Tailworm fixed in 1.104.4 | [P] | ✔ | https://tailscale.com/security-bulletins , https://tailscale.com/blog/tailscale-ssh-findings-fixes | no |
| Serve binds to the Tailscale interface (changelog 2026-10-13) | [P] | ✘ client v1.104.1 (2026-10-07); changelog mentions it only in a Kubernetes operator entry | source at v1.102.5 / v1.104.1 / v1.106.4 | no |
| Let's Encrypt 45-day / 64-day schedule | [S] | ✔ | https://letsencrypt.org/2025/12/02/from-90-to-45.html , https://letsencrypt.org/2026/10/07/64-day-certs.html | no |
| Let's Encrypt renewals exempt from rate limits | new | ✔ | https://letsencrypt.org/2026/02/24/rate-limits-45-day-certs.html | no |
| Let's Encrypt plans ML-DSA certificates and recommends P-384 | new | ✔ | https://letsencrypt.org/2026/12/03/crypto-algorithms.html | no: watch item |
| Serve renews via ARI, fallback at 2/3 of lifetime | [P] | ✔ | https://github.com/tailscale/tailscale/blob/v1.106.4/feature/acme/cert.go | no |
| Tailscale requests no ACME profile, so it gets the default lifetimes | new | ⚠ inference from source | same | no |
| CT exposure of machine and tailnet names; tailnet name re-roll limit | [P] | ✔ | https://tailscale.com/docs/how-to/set-up-https-certificates , https://tailscale.com/docs/concepts/tailnet-name | no |
| ts.net on PSL; 34-hour lockout; not HSTS-preloaded | [P] | ✔ | PSL file, Tailscale HTTPS doc, hstspreload.org API | no |
| rustls PQ default version (0.23.22 / .27 / .37) | [S] | ✘ .22 low priority, .27 preferred by default, .48 preferred always; `ring` deprecated | https://github.com/rustls/rustls/releases | yes: pin ≥ 0.23.48 with aws-lc-rs |
| Android platform TLS offers X25519MLKEM768 | UNVERIFIED | ⚠ platform still unverified; ✔ `conscrypt-android` ≥ 2.7.0 by default | https://github.com/google/conscrypt/releases | yes: bundle `conscrypt-android` ≥ 2.9.0 |
| Planned systemd directives valid and current | UNVERIFIED | ✔ (systemd 262) | systemd.exec(5), systemd.resource-control(5) | yes: `IPAddressAllow=localhost` for TCP; `AF_INET` if outbound IP is needed |
| `MemoryDenyWriteExecute` vs JIT | UNVERIFIED | ✔ fine for plain Rust | systemd.exec(5) | no |
| `IPAddressDeny=any` with a Unix socket behind Serve | UNVERIFIED | ✔ unaffected (IP sockets only) | systemd.resource-control(5) | no |
| `LoadCredential` / `systemd-creds` | UNVERIFIED | ✔ | systemd.exec(5), systemd-creds(1) | no |
| LUKS + TPM2 (`systemd-cryptenroll`) vs Clevis/Tang | UNVERIFIED | ✔ (+ `--tpm2-with-pin`, Clevis SSS) | systemd-cryptenroll(1), Clevis README | no |
| Raspberry Pi has no hardware key store | new | ✔ | https://www.raspberrypi.com/documentation/computers/raspberry-pi.html | yes: no TPM unlock or `--encrypt-state` on Pi 5 |
| Raspberry Pi has no battery-backed clock | UNVERIFIED | ✘ Pi 5 has an RTC; backup cell optional (J5) | same | yes: fit the RTC cell |
| Pi 5 boots from NVMe (M.2 HAT+) | UNVERIFIED | ✔ | same | no |
| SD-card wear; SSD power-loss corruption | UNVERIFIED | ⚠ general knowledge | none | no |
| Container hardening bullet | UNVERIFIED | ⚠ not re-read | none | no |
| WorkManager: 15-minute minimum, system defers | UNVERIFIED | ✔ | Android developer docs (define-work) | no |
| ntfy: "0-1% of battery in 17h" | [S] | ✔ verbatim | https://docs.ntfy.sh/faq/ | no |
| UnifiedPush distributors; battery-optimisation exemption | [S] | ✔ (gCompat-UP uses Google) | https://unifiedpush.org/users/distributors/ | no |
| Reports of missed UnifiedPush notifications | [S] | ⚠ no primary source | — | no |
| Firefox DoH bug 2058229 (strict custom DoH) | [S] | ✘ cause is the new "Always warn" default in Custom mode (Max Protection); workarounds differ on Android; no Tailscale KB | https://bugzilla.mozilla.org/show_bug.cgi?id=2058229 | yes: documentation text |
| Android Private DNS vs MagicDNS (Tailscale KB) | [P] (issue) | ✘ no KB exists; Tailscale calls them "not interoperable"; all DNS can fail | https://github.com/tailscale/tailscale/issues/915 | yes: diagnostics and docs |
| Detect tailnet via `TRANSPORT_VPN`; Tailscale intents | UNVERIFIED / [S] | ✔ (API exists; intents exist but issue #14148 "not reliable") | Android API reference; tailscale-android manifest | no |
| Vaultwarden wiki backup guidance | [S] | ✔ | Vaultwarden wiki | no |
| Vaultwarden forum: no supported HA | [S] | ✔ (websockets break with > 1 instance; maintainer advises active-passive) | Vaultwarden forum thread 3285 | no |
| Vaultwarden push needs official-store apps | [S] | ✔ | Vaultwarden wiki | no |
| Immich: three options, never forward the port | [S] | ✔ | https://docs.immich.app/guides/remote-access | no |
| Jellyfin: only 100.x with port | [S] | ✘ also documents a remote reverse proxy over Tailscale | https://jellyfin.org/docs/general/post-install/networking/tailscale/ | no |
| Community "Vaultwarden behind Tailscale" guides | [S] | ⚠ not re-read | — | no |
| Tool versions (restic, kopia, LiteFS, rqlite, dqlite, Uptime Kuma, ntfy, NetBird, Nebula) | [P] | ✔ still latest | GitHub releases | no |
