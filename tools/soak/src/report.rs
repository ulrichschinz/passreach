// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The report of a run: `report.jsonl`, one line at the start, one per
//! finished round, one whenever an interrupted run continues, one at the
//! end. A run continues only with the same settings and programs, and the
//! report says how often it was interrupted.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::model::Finding;
use crate::soak::{Config, KNOWN, Outcome};

/// A run's report file and its progress.
pub struct Report {
    path: PathBuf,
    /// Seed of the run; the round seeds follow from it.
    pub seed: u64,
    /// Finished rounds.
    pub rounds: u64,
    /// Seconds of finished rounds.
    pub done_secs: u64,
    /// Rounds with findings.
    pub failed: u64,
    /// How often the run was interrupted and continued.
    pub interruptions: u64,
    /// The interruption cut off the line of a failed round: its directory
    /// must be kept when the round is repeated.
    pub cut_failure: bool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Report {
    /// Opens the report in `dir`: continues the last run if it was
    /// interrupted and had the same settings, else starts a new one (an
    /// old report is kept under another name).
    pub fn open(
        dir: &Path,
        seconds: u64,
        seed: Option<u64>,
        cfg: &Config,
        fresh: bool,
    ) -> Result<Self, String> {
        let path = dir.join("report.jsonl");
        let settings = json!({
            "seconds": seconds, "round": cfg.round_secs, "checkpoint": cfg.checkpoint_secs,
            "clients": cfg.clients, "max_items": cfg.max_items, "stale_edits": cfg.stale,
            "strict": cfg.strict, "plant_loss": cfg.plant_loss,
            "plant_undone": cfg.plant_undone, "programs": cfg.programs,
        });
        // Bytes, because a line may be cut off anywhere.
        let old = std::fs::read(&path).unwrap_or_default();
        let whole = old.iter().rposition(|b| *b == b'\n').map_or(0, |n| n + 1);
        let (old, tail) = old.split_at(whole);
        let old = String::from_utf8_lossy(old);
        let mut tail = String::from_utf8_lossy(tail).into_owned();
        let mut lines: Vec<Option<Value>> =
            old.lines().map(|l| serde_json::from_str(l).ok()).collect();
        // Only the line break may be missing.
        let unbroken = serde_json::from_str::<Value>(&tail).ok();
        if unbroken.as_ref().is_some_and(Value::is_object) {
            lines.push(unbroken);
            tail.clear();
        }
        // A damaged line elsewhere hides a round: such a run cannot go on.
        let damaged = lines.iter().any(Option::is_none);
        let lines: Vec<Value> = lines.into_iter().flatten().collect();
        let start = lines.first().map(|l| &l["start"]);
        let open = lines.iter().all(|l| l["end"].is_null());
        if let Some(s) = start
            && open
            && !damaged
            && !fresh
            && s["settings"] == settings
            && seed.is_none_or(|n| s["seed"] == n)
        {
            let rounds: Vec<&Value> = lines
                .iter()
                .map(|l| &l["round"])
                .filter(|r| r.is_object())
                .collect();
            let failed = |r: &&&Value| r["findings"].as_array().is_some_and(|f| !f.is_empty());
            let resumes = || lines.iter().map(|l| &l["resume"]).filter(|r| r.is_object());
            let cut_before = resumes().filter(|r| r["cut_failure"] == true).count();
            let cut_failure = tail.contains("\"findings\":[{");
            let failed = rounds.iter().filter(failed).count() + cut_before;
            let mut r = Self {
                path,
                seed: s["seed"].as_u64().unwrap_or_default(),
                rounds: rounds.len() as u64,
                done_secs: rounds.iter().filter_map(|r| r["seconds"].as_u64()).sum(),
                failed: failed as u64 + u64::from(cut_failure),
                interruptions: resumes().count() as u64 + 1,
                cut_failure,
            };
            r.mend(whole as u64, tail.is_empty())?;
            // The unfinished round is repeated from its start.
            let mut resume = json!({"time": now(), "repeats_round": r.rounds});
            if !tail.is_empty() {
                resume["cut_off"] = json!(tail);
                resume["cut_failure"] = json!(cut_failure);
            }
            r.line(&json!({"resume": resume}))?;
            return Ok(r);
        }
        if !old.is_empty() || !tail.is_empty() {
            let at = start.and_then(|s| s["time"].as_u64()).unwrap_or_default();
            let kept = (0..).map(|n| dir.join(format!("report-{at}-{n}.jsonl")));
            if let Some(kept) = kept.into_iter().find(|p| !p.exists()) {
                if open && !fresh {
                    println!(
                        "not continued: the run in {} has other settings, another seed or other \
                         programs, or its report is damaged",
                        kept.display()
                    );
                }
                std::fs::rename(&path, kept).map_err(|e| format!("old report: {e}"))?;
            }
        }
        let mut r = Self {
            path,
            seed: seed.unwrap_or_else(now),
            rounds: 0,
            done_secs: 0,
            failed: 0,
            interruptions: 0,
            cut_failure: false,
        };
        r.line(
            &json!({"start": {"time": now(), "seed": r.seed, "settings": settings,
                       "version": env!("CARGO_PKG_VERSION")}}),
        )?;
        Ok(r)
    }

    /// The report file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Repairs the end of the file after an interruption: completes the
    /// last line, or cuts off what was written of it after byte `whole`.
    fn mend(&self, whole: u64, complete: bool) -> Result<(), String> {
        let file = OpenOptions::new().read(true).append(true).open(&self.path);
        file.and_then(|mut f| {
            if !complete {
                f.set_len(whole)?;
            } else if f.metadata()?.len() > whole {
                f.write_all(b"\n")?;
            }
            f.sync_all()
        })
        .map_err(|e| format!("{}: {e}", self.path.display()))
    }

    fn line(&mut self, v: &Value) -> Result<(), String> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut f| {
                f.write_all(format!("{v}\n").as_bytes())
                    .and_then(|()| f.sync_all())
            })
            .map_err(|e| format!("{}: {e}", self.path.display()))
    }

    /// Records a finished round.
    pub fn round(&mut self, seed: u64, o: &Outcome) -> Result<(), String> {
        let list = |f: &[Finding]| -> Vec<Value> {
            f.iter()
                .map(|f| json!({"kind": f.kind, "detail": f.detail}))
                .collect()
        };
        let (findings, known) = (list(&o.findings), list(&o.known));
        let stats: serde_json::Map<String, Value> = o
            .stats
            .iter()
            .map(|(k, n)| ((*k).to_owned(), json!(n)))
            .collect();
        let verdict = if findings.is_empty() { "ok" } else { "FAILED" };
        println!(
            "{verdict:<10} round {} seed {seed}: {}",
            self.rounds,
            Value::Object(stats.clone())
        );
        for (kind, scenario) in KNOWN {
            let n = o.known.iter().filter(|f| f.kind == *kind).count();
            if n > 0 {
                println!("known bug  {n} x {kind} (scenario {scenario})");
            }
        }
        for f in o.findings.iter().take(10) {
            println!("           {}: {}", f.kind, f.detail);
        }
        self.line(
            &json!({"round": {"number": self.rounds, "time": now(), "seed": seed,
                          "seconds": o.seconds, "stats": stats, "findings": findings, "known_bugs": known}}),
        )?;
        self.rounds += 1;
        self.done_secs += o.seconds;
        self.failed += u64::from(!o.findings.is_empty());
        Ok(())
    }

    /// Records the end of the run; true if no round failed.
    pub fn end(&mut self) -> Result<bool, String> {
        let ok = self.failed == 0;
        self.line(
            &json!({"end": {"time": now(), "ok": ok, "rounds": self.rounds,
                          "seconds": self.done_secs, "failed": self.failed,
                          "interruptions": self.interruptions}}),
        )?;
        let verdict = if ok { "ok" } else { "FAILED" };
        println!(
            "{verdict:<10} {} rounds, {} s, {} failed, {} interruptions",
            self.rounds, self.done_secs, self.failed, self.interruptions
        );
        Ok(ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            bin_dir: PathBuf::new(),
            programs: "p1".to_owned(),
            clients: 3,
            round_secs: 10,
            checkpoint_secs: 5,
            max_items: 9,
            stale: false,
            pauses: true,
            strict: false,
            plant_loss: false,
            plant_undone: false,
        }
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let name = format!("pr-soak-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn open(&self, seconds: u64, seed: Option<u64>) -> Report {
            Report::open(&self.0, seconds, seed, &cfg(), false).unwrap()
        }

        fn write(&self, bytes: &[u8]) {
            let path = self.0.join("report.jsonl");
            let mut f = OpenOptions::new().append(true).open(path).unwrap();
            f.write_all(bytes).unwrap();
        }

        /// Every line of the report must be readable.
        fn lines(&self) -> Vec<Value> {
            let text = std::fs::read_to_string(self.0.join("report.jsonl")).unwrap();
            assert!(text.ends_with('\n'));
            text.lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn outcome(findings: Vec<Finding>, seconds: u64) -> Outcome {
        Outcome {
            stats: Default::default(),
            findings,
            known: Vec::new(),
            seconds,
        }
    }

    fn good() -> Outcome {
        outcome(Vec::new(), 10)
    }

    fn bad() -> Outcome {
        outcome(vec![Finding::new("lost-value", "x")], 4)
    }

    #[test]
    fn an_interrupted_run_continues_and_a_finished_one_does_not() {
        let dir = Dir::new("continue");
        let mut r = dir.open(30, Some(5));
        r.round(1, &good()).unwrap();
        r.round(2, &bad()).unwrap();
        // Only the seconds a round really ran count.
        let r = dir.open(30, None);
        assert_eq!((r.seed, r.rounds, r.done_secs, r.failed), (5, 2, 14, 1));
        assert_eq!(r.interruptions, 1);
        // Other settings are another run.
        let mut other = dir.open(31, Some(6));
        assert_eq!((other.seed, other.rounds, other.interruptions), (6, 0, 0));
        assert!(other.end().unwrap());
        assert_eq!(dir.open(31, None).interruptions, 0);
    }

    #[test]
    fn rounds_after_a_line_cut_off_are_counted() {
        let dir = Dir::new("cut");
        dir.open(90, Some(5)).round(1, &good()).unwrap();
        dir.write(b"{\"round\": {\"sec");
        let mut r = dir.open(90, None);
        assert_eq!((r.rounds, r.failed, r.cut_failure), (1, 0, false));
        r.round(2, &bad()).unwrap();
        let mut r = dir.open(90, None);
        assert_eq!((r.rounds, r.failed, r.interruptions), (2, 1, 2));
        assert!(!r.end().unwrap());
        let lines = dir.lines();
        assert_eq!(lines[2]["resume"]["cut_off"], "{\"round\": {\"sec");
        assert_eq!(lines.last().unwrap()["end"]["interruptions"], 2);
    }

    #[test]
    fn a_failure_whose_line_was_cut_off_is_not_forgotten() {
        let dir = Dir::new("cut-failure");
        dir.open(90, Some(5)).round(1, &bad()).unwrap();
        // The same line again, without its end.
        let text = std::fs::read_to_string(dir.0.join("report.jsonl")).unwrap();
        let line = text.lines().last().unwrap();
        dir.write(&line.as_bytes()[..line.len() - 9]);
        let mut r = dir.open(90, None);
        assert_eq!((r.rounds, r.failed, r.cut_failure), (1, 2, true));
        r.round(2, &good()).unwrap();
        let mut r = dir.open(90, None);
        assert_eq!((r.rounds, r.failed, r.cut_failure), (2, 2, false));
        assert!(!r.end().unwrap());
    }

    #[test]
    fn a_line_that_only_lacks_its_line_break_counts() {
        let dir = Dir::new("unbroken");
        dir.open(90, Some(5)).round(1, &bad()).unwrap();
        let path = dir.0.join("report.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.trim_end()).unwrap();
        let r = dir.open(90, None);
        assert_eq!((r.rounds, r.failed), (1, 1));
        assert_eq!(dir.lines().len(), 3);
    }

    #[test]
    fn a_damaged_report_or_other_programs_start_a_new_run() {
        let dir = Dir::new("damaged");
        dir.open(90, Some(5)).round(1, &good()).unwrap();
        dir.write(b"{\"round\": {\"sec{\"round\":{}}\n");
        assert_eq!(dir.open(90, Some(5)).rounds, 0);
        dir.open(90, Some(5)).round(1, &good()).unwrap();
        let rebuilt = Config {
            programs: "p2".to_owned(),
            ..cfg()
        };
        let r = Report::open(&dir.0, 90, Some(5), &rebuilt, false).unwrap();
        assert_eq!((r.rounds, r.interruptions), (0, 0));
    }
}
