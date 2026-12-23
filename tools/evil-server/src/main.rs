// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr-evil-server`: a malicious server in front of a real `passreachd`, to
//! try an attack by hand against any client. The automated runs are the
//! tests of this package (`just attack-test`).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use pr_evil_server::attacks::{CATALOGUE, by_name};
use pr_evil_server::{EvilServer, ServerKey};

const USAGE: &str = "usage: pr-evil-server --upstream http://127.0.0.1:PORT --data DIR \
                     --attack NAME [--listen ADDR]\n       pr-evil-server --list\n\n\
                     DIR is the --data directory of the passreachd at --upstream (without\n\
                     --seed-key): the attack server signs with that server's key. The client\n\
                     must use the address of the attack server. Never use real data.";

/// Name and version of this binary, as shown to the user.
fn banner() -> String {
    format!("pr-evil-server {}", env!("CARGO_PKG_VERSION"))
}

#[derive(Debug)]
struct Args {
    upstream: String,
    data: PathBuf,
    attack: String,
    listen: SocketAddr,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let (mut upstream, mut data, mut attack) = (None, None, None);
    let mut listen = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().ok_or_else(|| format!("{a}\n{USAGE}"))?;
        match a.as_str() {
            "--upstream" => upstream = Some(v.clone()),
            "--data" => data = Some(PathBuf::from(v)),
            "--attack" => attack = Some(v.clone()),
            "--listen" => listen = v.parse().map_err(|e| format!("--listen: {e}"))?,
            _ => return Err(format!("unknown argument {a}\n{USAGE}")),
        }
    }
    let need = |name: &str| format!("{name} is required\n{USAGE}");
    Ok(Args {
        upstream: upstream.ok_or_else(|| need("--upstream"))?,
        data: data.ok_or_else(|| need("--data"))?,
        attack: attack.ok_or_else(|| need("--attack"))?,
        listen,
    })
}

async fn run(args: Args) -> Result<(), String> {
    let attack =
        by_name(&args.attack).ok_or_else(|| format!("no attack {:?}; see --list", args.attack))?;
    let key = ServerKey::from_data_dir(&args.data)?;
    let evil = EvilServer::start(args.listen, &args.upstream, key).await?;
    evil.attack(attack);
    println!("{}", banner());
    println!("base URL   {}", evil.base_url());
    println!("attack     {}", args.attack);
    println!("Ctrl-C stops the server.");
    // Until the process is killed.
    core::future::pending().await
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help") => {
            println!("{}\n\n{USAGE}", banner());
            return ExitCode::SUCCESS;
        }
        Some("--list") => {
            for n in CATALOGUE {
                println!("{:<26} {}", n.name, n.what);
            }
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let result = parse(&args).and_then(|a| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {e}"))?
            .block_on(run(a))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pr-evil-server: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn banner_names_the_binary() {
        assert!(banner().starts_with("pr-evil-server "));
    }

    #[test]
    fn arguments() {
        let base = ["--upstream", "http://127.0.0.1:1", "--data", "d"];
        let x = parse(&a(&[&base[..], &["--attack", "kdf-lowered"]].concat())).unwrap();
        assert_eq!(x.attack, "kdf-lowered");
        assert!(x.listen.ip().is_loopback());
        assert!(parse(&a(&base)).is_err());
        assert!(parse(&a(&["--attack"])).is_err());
        assert!(parse(&a(&["--nope", "1"])).is_err());
    }
}
