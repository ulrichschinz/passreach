// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr-mock-server`: runs the in-memory mock of the PassReach API.
//!
//! ```text
//! pr-mock-server [--listen ADDR] [--page-size N] [--identity-seed TEXT] [--no-admin]
//! ```
//! Prints the base URL and the pinned server id, then serves until Ctrl-C.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::process::ExitCode;

use pr_mock_server::util::hex;
use pr_mock_server::{Config, MockServer};

const USAGE: &str =
    "usage: pr-mock-server [--listen ADDR] [--page-size N] [--identity-seed TEXT] [--no-admin]";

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
            "--no-admin" => config.admin = false,
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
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
            "--no-admin",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let c = parse_args(&args).unwrap();
        assert_eq!(c.listen.port(), 9000);
        assert_eq!(c.limits.page, 5);
        assert!(!c.admin);
        assert!(parse_args(&["--page-size".to_owned(), "0".to_owned()]).is_err());
        assert!(parse_args(&["--bogus".to_owned()]).is_err());
    }
}
