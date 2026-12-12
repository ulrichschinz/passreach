// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr-vectors`: runs the registered vector suites (ADR 0010).
//!
//! ```text
//! pr-vectors list                                  suite names
//! pr-vectors files [--root DIR] [--suite NAME]...  input files, one per line
//! pr-vectors run [--root DIR | --bundle-stdin] [--suite NAME]... [--json]
//! ```
//!
//! `run` reads the files from `--root` (default: the current directory) or,
//! with `--bundle-stdin`, from a bundle on standard input; this is how the
//! WASM build gets its files. It prints a summary, or with `--json` the
//! canonical report. Exit status: 0 all passed, 1 a suite failed, 2 usage
//! or input error.

#![forbid(unsafe_code)]

use pr_vectors::{Bundle, Report, Source, input_files, run, select, suites};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Files below a directory on disk.
struct Disk {
    root: PathBuf,
}

impl Disk {
    fn walk(&self, rel: &str, out: &mut Vec<String>) -> Result<(), String> {
        let dir = self.root.join(rel);
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{rel}: {e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{rel}: {e}"))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| format!("{rel}: file name is not UTF-8"))?;
            let path = format!("{rel}{name}");
            let kind = entry.file_type().map_err(|e| format!("{path}: {e}"))?;
            if kind.is_dir() {
                self.walk(&format!("{path}/"), out)?;
            } else if kind.is_file() {
                out.push(path);
            }
        }
        Ok(())
    }
}

impl Source for Disk {
    fn read(&self, path: &str) -> Result<String, String> {
        pr_vectors::check_path(path)?;
        std::fs::read_to_string(self.root.join(path)).map_err(|e| format!("{path}: {e}"))
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        pr_vectors::check_path(dir.trim_end_matches('/'))?;
        let mut out = Vec::new();
        self.walk(dir, &mut out)?;
        out.sort();
        Ok(out)
    }
}

struct Args {
    command: String,
    root: PathBuf,
    bundle: bool,
    json: bool,
    suites: Vec<String>,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let command = it.next().ok_or("missing command: list, files or run")?;
    let mut args = Args {
        command,
        root: PathBuf::from("."),
        bundle: false,
        json: false,
        suites: Vec::new(),
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--root" => args.root = PathBuf::from(it.next().ok_or("--root needs a value")?),
            "--suite" => args.suites.push(it.next().ok_or("--suite needs a value")?),
            "--bundle-stdin" => args.bundle = true,
            "--json" => args.json = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(args)
}

fn read_bundle() -> Result<Bundle, String> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| format!("standard input: {e}"))?;
    Bundle::parse(&text)
}

fn print(text: &str) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| format!("standard output: {e}"))
}

fn main_inner(args: Args) -> Result<bool, String> {
    let selected = select(suites::ALL, &args.suites)?;
    match args.command.as_str() {
        "list" => {
            let names: Vec<&str> = selected.iter().map(|s| s.name()).collect();
            print(&format!("{}\n", names.join("\n")))?;
            Ok(true)
        }
        "files" => {
            let files = input_files(&selected, &Disk { root: args.root })?;
            print(&format!("{}\n", files.join("\n")))?;
            Ok(true)
        }
        "run" => {
            let report: Report = if args.bundle {
                run(&selected, &read_bundle()?)
            } else {
                if !Path::new(&args.root).is_dir() {
                    return Err(format!("--root {} is not a directory", args.root.display()));
                }
                run(&selected, &Disk { root: args.root })
            };
            print(&if args.json {
                report.to_json()
            } else {
                report.summary()
            })?;
            Ok(report.ok())
        }
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    let result = parse_args(std::env::args().skip(1)).and_then(main_inner);
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "pr-vectors: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Disk, parse_args};
    use pr_vectors::{Source, run, suites};
    use std::path::PathBuf;

    fn repo() -> PathBuf {
        PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    #[test]
    fn arguments() {
        let a = parse_args(
            [
                "run",
                "--root",
                "x",
                "--suite",
                "a",
                "--suite",
                "b",
                "--json",
                "--bundle-stdin",
            ]
            .map(String::from)
            .into_iter(),
        )
        .unwrap();
        assert_eq!(a.command, "run");
        assert_eq!(a.root, PathBuf::from("x"));
        assert_eq!(a.suites, ["a", "b"]);
        assert!(a.json && a.bundle);
        assert!(parse_args(std::iter::empty()).is_err());
        assert!(parse_args(["run", "--root"].map(String::from).into_iter()).is_err());
        assert!(parse_args(["run", "--x"].map(String::from).into_iter()).is_err());
    }

    #[test]
    fn every_registered_suite_passes_on_the_repository() {
        let report = run(suites::ALL, &Disk { root: repo() });
        assert!(report.ok(), "{}", report.summary());
    }

    #[test]
    fn disk_refuses_paths_outside_the_root() {
        let d = Disk { root: repo() };
        assert!(d.read("../etc/passwd").is_err());
        assert!(d.list("../").is_err());
        assert!(d.read("missing.json").is_err());
        assert!(d.list("missing/").is_err());
    }
}
