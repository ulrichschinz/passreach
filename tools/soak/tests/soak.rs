// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The soak itself, briefly: it passes on the real programs, and it fails
//! when a value is missing.

#![allow(clippy::expect_used, reason = "test code")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// `pr-soak` with `args` and the directory `name`.
fn command(name: &str, args: &[&str]) -> (Command, PathBuf) {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_pr-soak"));
    for program in ["passreachd", "passreach"] {
        assert!(
            bin.with_file_name(program).is_file(),
            "{program} is missing next to {}: run `cargo build -p pr-server -p pr-cli` first \
             (a test run of the whole workspace builds both)",
            bin.display()
        );
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let mut c = Command::new(&bin);
    c.args(args).arg("--dir").arg(&dir);
    (c, dir)
}

/// Runs a command to its end; returns exit code, output, report.
fn finish((mut c, dir): (Command, PathBuf)) -> (Option<i32>, String, String) {
    let out = c.output().expect("pr-soak starts");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    let report = std::fs::read_to_string(dir.join("report.jsonl")).unwrap_or_default();
    (out.status.code(), text, report)
}

/// Runs `pr-soak` in a new directory; returns exit code, output, report.
fn soak(name: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let c = command(name, args);
    let _ = std::fs::remove_dir_all(&c.1);
    finish(c)
}

/// The command lines of all processes that name `dir`.
fn processes(dir: &Path) -> Vec<String> {
    let out = Command::new("ps")
        .args(["-ax", "-ww", "-o", "command="])
        .output()
        .expect("ps runs");
    let dir = dir.to_string_lossy();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains(&*dir))
        .map(str::to_owned)
        .collect()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

const SHORT: [&str; 9] = [
    "run",
    "--seconds",
    "10",
    "--round",
    "10",
    "--checkpoint",
    "5",
    "--seed",
    "7",
];

#[test]
fn a_short_run_passes_and_reports_its_seed() {
    let (code, text, report) = soak("pass", &SHORT);
    assert_eq!(code, Some(0), "{text}");
    assert!(report.contains("\"seed\":7"), "{report}");
    assert!(!report.contains("\"changes\":0"), "{report}");
    assert!(report.contains("\"interruptions\":0"), "{report}");
}

#[test]
fn a_missing_value_fails_the_run() {
    let mut args = SHORT.to_vec();
    args.push("--plant-loss");
    let (code, text, report) = soak("planted", &args);
    assert_eq!(code, Some(1), "{text}");
    assert!(report.contains("lost-"), "{report}");
}

#[test]
fn a_change_without_effect_fails_the_run() {
    let mut args = SHORT.to_vec();
    args.push("--plant-undone");
    let (code, text, report) = soak("undone", &args);
    assert_eq!(code, Some(1), "{text}");
    assert!(report.contains("deletion-undone"), "{report}");
    assert!(report.contains("own-edit-reverted"), "{report}");
}

/// SIGKILL is the hardest way to end: nothing can be cleaned up.
#[test]
fn a_killed_run_leaves_no_process_and_says_that_it_was_interrupted() {
    let (mut c, dir) = command("killed", &SHORT);
    let _ = std::fs::remove_dir_all(&dir);
    let mut run = c.stdout(Stdio::null()).spawn().expect("pr-soak starts");
    wait_until("the round starts", || {
        std::fs::read_dir(&dir).is_ok_and(|d| {
            d.flatten().any(|e| {
                let journal = e.path().join("journal.jsonl");
                std::fs::metadata(journal).is_ok_and(|m| m.len() > 0)
            })
        })
    });
    assert!(processes(&dir).iter().any(|p| p.contains("passreachd")));
    run.kill().expect("kill");
    run.wait().expect("wait");
    wait_until("no process is left", || processes(&dir).is_empty());

    let (code, text, report) = finish(command("killed", &SHORT));
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("interruption 1; round 0"), "{text}");
    assert!(report.contains("\"repeats_round\":0"), "{report}");
    assert!(report.contains("\"interruptions\":1"), "{report}");
}
