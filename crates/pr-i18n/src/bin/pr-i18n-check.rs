// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr-i18n-check [I18N_DIR]`: checks the Fluent files and the term list
//! (ADR 0421). Exit code 0 when every rule passes, 1 on findings, 2 when the
//! files cannot be read. `just i18n` runs it on `i18n/`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let root = std::env::args_os()
        .nth(1)
        .map_or_else(|| PathBuf::from("i18n"), PathBuf::from);
    match pr_i18n::check::check_dir(&root) {
        Err(e) => {
            eprintln!("i18n: cannot read {}: {e}", root.display());
            ExitCode::from(2)
        }
        Ok((findings, _)) if !findings.is_empty() => {
            for f in &findings {
                eprintln!("{}/{f}", root.display());
            }
            eprintln!("i18n: {} finding(s).", findings.len());
            ExitCode::FAILURE
        }
        Ok((_, summary)) => {
            println!(
                "i18n: {} messages in {} files, identical in de and en; all rules pass.",
                summary.keys, summary.files
            );
            ExitCode::SUCCESS
        }
    }
}
