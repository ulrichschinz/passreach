// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! End-to-end scenarios and soak test (T-02, docs/05 §2.5): real clients
//! as processes of their own against a real `passreachd`. See README.md.

#![forbid(unsafe_code)]

mod audit;
mod model;
mod proc;
mod report;
mod rng;
mod scenario;
mod soak;
mod token;
mod worker;

use std::hash::Hasher;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use report::Report;
use rng::Rng;
use soak::Config;

const USAGE: &str = "\
usage: pr-soak run [options]            random rounds until the time is over
       pr-soak scenario NAME|all        fixed scenarios (list: pr-soak scenarios)
run:
  --seconds N        total time of the random part (default 86400)
  --round N          seconds per round, each with a new account (default 3600)
  --checkpoint N     seconds between two checks of all devices (default 60)
  --clients N        devices (default 3)
  --max-items N      items per vault (default 40)
  --seed N           seed of the run (default: from the clock)
  --round-seed N     only one round, with this seed (from a report); it has
                     its own report in DIR/seed-N
  --stale-edits      also edits that started before a sync
  --strict           known product bugs fail the run too
  --plant-loss       test of the test, a value is missing: the run must fail
  --plant-undone     the same for a deletion and a move to the trash
  --fresh            do not continue an interrupted run
both:
  --dir D            working directory and report (default target/soak)
  --bin-dir D        directory of passreachd and passreach (default: own)
";

/// Options `--name value` and flags `--name`.
struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        let n = self.0.len();
        self.0.retain(|a| a != name);
        self.0.len() != n
    }

    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let Some(at) = self.0.iter().position(|a| a == name) else {
            return Ok(None);
        };
        self.0.remove(at);
        if at < self.0.len() {
            Ok(Some(self.0.remove(at)))
        } else {
            Err(format!("{name} needs a value"))
        }
    }

    fn number(&mut self, name: &str) -> Result<Option<u64>, String> {
        self.value(name)?
            .map(|v| v.parse().map_err(|_| format!("{name}: not a number: {v}")))
            .transpose()
    }

    fn end(&self) -> Result<(), String> {
        match self.0.first() {
            Some(a) => Err(format!("unknown argument {a}\n{USAGE}")),
            None => Ok(()),
        }
    }
}

fn dirs(args: &mut Args) -> Result<(PathBuf, PathBuf), String> {
    let dir = args.value("--dir")?.unwrap_or_else(|| "target/soak".into());
    let bin = match args.value("--bin-dir")? {
        Some(d) => PathBuf::from(d),
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .ok_or("own directory unknown")?,
    };
    for name in ["passreachd", "passreach"] {
        if !bin.join(name).is_file() {
            return Err(format!(
                "{} is missing; build it first",
                bin.join(name).display()
            ));
        }
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    let dir = std::fs::canonicalize(&dir).map_err(|e| format!("{dir}: {e}"))?;
    Ok((dir, bin))
}

/// A number for the programs of a run, so that a rebuilt one does not
/// continue the run of another build. Not cryptographic.
fn programs(bin_dir: &Path) -> Result<String, String> {
    let own = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let mut hash = std::hash::DefaultHasher::new();
    for path in [bin_dir.join("passreachd"), bin_dir.join("passreach"), own] {
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        hash.write(&bytes);
    }
    Ok(format!("{:016x}", hash.finish()))
}

fn run(mut args: Args) -> Result<bool, String> {
    let (mut dir, bin_dir) = dirs(&mut args)?;
    let one = args.number("--round-seed")?;
    if let Some(seed) = one {
        // Apart from an interrupted run, which can still be continued.
        dir = dir.join(format!("seed-{seed}"));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let lock = std::fs::File::create(dir.join("lock")).map_err(|e| format!("lock: {e}"))?;
    if lock.try_lock().is_err() {
        return Err(format!("another run is working in {}", dir.display()));
    }
    let cfg = Config {
        programs: programs(&bin_dir)?,
        bin_dir,
        clients: args.number("--clients")?.unwrap_or(3),
        round_secs: args.number("--round")?.unwrap_or(3600).max(1),
        checkpoint_secs: args.number("--checkpoint")?.unwrap_or(60),
        max_items: args.number("--max-items")?.unwrap_or(40),
        stale: args.flag("--stale-edits"),
        pauses: true,
        strict: args.flag("--strict"),
        plant_loss: args.flag("--plant-loss"),
        plant_undone: args.flag("--plant-undone"),
    };
    let seconds = args.number("--seconds")?.unwrap_or(86_400);
    let seed = args.number("--seed")?;
    let fresh = args.flag("--fresh") || one.is_some();
    args.end()?;

    let mut report = Report::open(&dir, seconds, seed, &cfg, fresh)?;
    println!("report     {}", report.path().display());
    println!("seed       {}", report.seed);
    if report.interruptions > 0 {
        println!(
            "continued  after {} rounds ({} s, {} failed), interruption {}; round {} starts again",
            report.rounds, report.done_secs, report.failed, report.interruptions, report.rounds
        );
    }
    while report.done_secs < seconds && report.failed < 3 {
        let round_seed = one.unwrap_or_else(|| Rng::fork(report.seed, report.rounds).next());
        let mut cfg = cfg.clone();
        cfg.round_secs = cfg.round_secs.min(seconds - report.done_secs);
        let work = dir.join(format!("round-{}-{}", report.rounds, round_seed));
        // Left over from an interrupted run: the round starts again.
        if std::mem::take(&mut report.cut_failure) {
            let kept = dir.join(format!("failed-{}-{round_seed}", report.interruptions));
            if std::fs::rename(&work, &kept).is_ok() {
                println!("kept       {}", kept.display());
            }
        }
        let _ = std::fs::remove_dir_all(&work);
        let outcome = soak::round(&cfg, round_seed, &work);
        report.round(round_seed, &outcome)?;
        if outcome.findings.is_empty() {
            let _ = std::fs::remove_dir_all(&work);
        } else {
            println!("kept       {}", work.display());
        }
        if one.is_some() {
            break;
        }
    }
    report.end()
}

fn scenarios(mut args: Args) -> Result<bool, String> {
    let (dir, bin) = dirs(&mut args)?;
    let name = if args.0.is_empty() {
        "all".to_owned()
    } else {
        args.0.remove(0)
    };
    args.end()?;
    let mut ok = true;
    let mut found = false;
    for s in scenario::ALL
        .iter()
        .filter(|s| name == "all" || s.name == name)
    {
        found = true;
        let work = dir.join(format!("scenario-{}", s.name));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
        match ((s.run)(&bin, &work), s.known) {
            (Ok(()), None) => println!("ok         {}", s.name),
            (Ok(()), Some((bug, _))) => {
                println!("ok         {} (fixed: remove {bug} from its entry)", s.name);
            }
            (Err(e), Some((bug, text))) if e.contains(text) => {
                println!("known bug  {} ({bug}): {e}", s.name);
            }
            (Err(e), _) => {
                ok = false;
                println!(
                    "FAILED     {}: {e}\n           ({})",
                    s.name,
                    work.display()
                );
            }
        }
    }
    if found {
        Ok(ok)
    } else {
        Err(format!("no scenario {name}"))
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let command = if args.is_empty() {
        String::new()
    } else {
        args.remove(0)
    };
    let mut args = Args(args);
    let result = match command.as_str() {
        "run" => run(args),
        "scenario" => scenarios(args),
        "scenarios" => {
            for s in scenario::ALL {
                println!("{:<16} {}", s.name, s.about);
            }
            Ok(true)
        }
        // Internal: runs passreachd (see proc.rs).
        "guard" => proc::guard(&args.0),
        // Internal: one device (see worker.rs).
        "client" => (|| {
            let seed = args.number("--seed")?.unwrap_or(0);
            let net = args.value("--net")?.unwrap_or_default();
            let dir = args.value("--dir")?.ok_or("--dir is required")?;
            worker::main(Path::new(&dir), seed, &net).map(|()| true)
        })(),
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
