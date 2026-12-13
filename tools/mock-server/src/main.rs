// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr-mock-server`: runs the in-memory mock of the PassReach API.
//!
//! ```text
//! pr-mock-server [--listen ADDR] [--page-size N] [--identity-seed TEXT] [--no-admin]
//!                [--i-know-this-is-a-mock]
//! ```
//! Prints the base URL and the pinned server id, then serves until Ctrl-C.
//! A `--listen` address other than loopback is refused unless
//! `--i-know-this-is-a-mock` is given (ADR 0504).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::process::ExitCode;

use pr_mock_server::util::hex;
use pr_mock_server::{Config, MockServer};

const USAGE: &str = "usage: pr-mock-server [--listen ADDR] [--page-size N] [--identity-seed TEXT] \
                     [--rate-limits] [--no-admin] [--i-know-this-is-a-mock]";

/// Printed when the mock listens beyond loopback.
const EXPOSED_WARNING: &str = "WARNING: this is a MOCK server listening beyond loopback. It verifies no \
signature, its tokens are predictable and /mock/* (unless --no-admin) lets anyone who \
reaches it reset, roll back or rewrite its state. Never use it for real data.";

/// Parses the command line into a configuration.
fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut config = Config {
        listen: SocketAddr::from(([127, 0, 0, 1], 8787)),
        ..Config::default()
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match arg.as_str() {
            "--listen" => {
                config.listen = value("--listen")?
                    .parse()
                    .map_err(|e| format!("--listen: {e}"))?;
            }
            "--page-size" => {
                let n: u64 = value("--page-size")?
                    .parse()
                    .map_err(|e| format!("--page-size: {e}"))?;
                if n == 0 || n > 500 {
                    return Err("--page-size must be 1..500".to_owned());
                }
                config.limits.page = n;
            }
            "--identity-seed" => config.identity_seed = value("--identity-seed")?.into_bytes(),
            // The rate limits of api.md §1.6 with their default values.
            "--rate-limits" => config.rate_limits.enabled = true,
            "--no-admin" => config.admin = false,
            "--i-know-this-is-a-mock" => config.allow_non_loopback = true,
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    if !config.listen.ip().is_loopback() && !config.allow_non_loopback {
        return Err(format!(
            "--listen {}: the mock listens on loopback only; pass --i-know-this-is-a-mock \
             to bind it elsewhere",
            config.listen
        ));
    }
    Ok(config)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match parse_args(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pr-mock-server: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let exposed = !config.listen.ip().is_loopback();
    if exposed {
        eprintln!("{EXPOSED_WARNING}");
    }
    runtime.block_on(async move {
        let admin = config.admin;
        let server = match MockServer::start(config).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("pr-mock-server: cannot listen: {e}");
                return ExitCode::FAILURE;
            }
        };
        println!(
            "pr-mock-server {} (MOCK: no signature checks, fake response signer)",
            env!("CARGO_PKG_VERSION")
        );
        println!("base URL   {}", server.base_url());
        println!("server_id  {}", hex(&server.server_id()));
        println!(
            "admin      {}",
            if admin { "/mock/* enabled" } else { "disabled" }
        );
        if exposed {
            println!("{EXPOSED_WARNING}");
        }
        println!("Ctrl-C stops the server.");
        server.run_until_ctrl_c().await;
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    #[test]
    fn parses_arguments() {
        let args: Vec<String> = [
            "--listen",
            "127.0.0.1:9000",
            "--page-size",
            "5",
            "--rate-limits",
            "--no-admin",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let c = parse_args(&args).unwrap();
        assert_eq!(c.listen.port(), 9000);
        assert_eq!(c.limits.page, 5);
        assert!(!c.admin);
        assert!(c.rate_limits.enabled);
        assert_eq!(c.rate_limits.per_source, 30);
        assert!(!parse_args(&[]).unwrap().rate_limits.enabled);
        assert!(parse_args(&["--page-size".to_owned(), "0".to_owned()]).is_err());
        assert!(parse_args(&["--bogus".to_owned()]).is_err());
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn non_loopback_listen_needs_the_explicit_flag() {
        for addr in ["0.0.0.0:8787", "192.168.1.10:8787", "[::]:8787"] {
            let err = parse_args(&args(&["--listen", addr])).unwrap_err();
            assert!(err.contains("--i-know-this-is-a-mock"), "{addr}: {err}");
            let c = parse_args(&args(&["--listen", addr, "--i-know-this-is-a-mock"])).unwrap();
            assert!(c.allow_non_loopback);
        }
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let c = parse_args(&args(&["--listen", addr])).unwrap();
            assert!(!c.allow_non_loopback);
        }
        // The default is loopback.
        assert!(parse_args(&[]).unwrap().listen.ip().is_loopback());
    }
}
