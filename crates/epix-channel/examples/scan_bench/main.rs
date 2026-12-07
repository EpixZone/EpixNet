//! Pool scan benchmark (v0.7 work package 3, gate G3). See
//! `docs/scan-benchmark.md`.
//!
//! ```text
//! scan_bench build --kind today|next --dir DIR --records N [--seed S] [--pow-bits B]
//! scan_bench scan  --kind today|next-model --dir DIR [--generations G]
//!                  [--marks FILE] [--label TEXT] [--json FILE]
//! ```
//!
//! `today` runs the node's real receive path on real `epix-pool-1` records.
//! `next-model` runs a model of the v0.7 first-contact probe (see `model.rs`)
//! on records of the v0.7 size. Both read one shard at a time, on the calling
//! thread, so a run is the work of one core.

mod model;
mod pool;
mod today;

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const USAGE: &str = "usage:
  scan_bench build --kind today|next --dir DIR --records N [--seed S] [--pow-bits B]
  scan_bench scan  --kind today|next-model --dir DIR [--generations G] [--marks FILE] [--label TEXT] [--json FILE]";

#[derive(Debug, Default, PartialEq)]
struct Options {
    command: String,
    kind: String,
    dir: PathBuf,
    records: usize,
    seed: u64,
    pow_bits: u32,
    generations: usize,
    marks: Option<PathBuf>,
    label: String,
    json: Option<PathBuf>,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut out = Self {
            seed: 1,
            pow_bits: 4,
            generations: 3,
            ..Self::default()
        };
        out.command = args.next().ok_or("no command")?;
        let mut dir = None;
        let mut records = None;
        let mut given = Vec::new();
        while let Some(flag) = args.next() {
            given.push(flag.clone());
            let mut value = || args.next().ok_or(format!("{flag} needs a value"));
            let number = |text: String| {
                text.parse::<u64>()
                    .map_err(|_| format!("{flag}: not a number: {text}"))
            };
            match flag.as_str() {
                "--kind" => out.kind = value()?,
                "--dir" => dir = Some(PathBuf::from(value()?)),
                "--records" => records = Some(number(value()?)? as usize),
                "--seed" => out.seed = number(value()?)?,
                "--pow-bits" => out.pow_bits = number(value()?)? as u32,
                "--generations" => out.generations = number(value()?)? as usize,
                "--marks" => out.marks = Some(PathBuf::from(value()?)),
                "--label" => out.label = value()?,
                "--json" => out.json = Some(PathBuf::from(value()?)),
                other => return Err(format!("unknown option {other}")),
            }
        }
        out.dir = dir.ok_or("--dir is required")?;
        // Options that mean something for this command and kind. One that
        // does not apply is refused: silently ignoring `--marks` on a run
        // would report a cold scan that was not one.
        let applies: &[&str] = match (out.command.as_str(), out.kind.as_str()) {
            ("build", "today") => &["--records", "--pow-bits"],
            ("build", "next") => &["--records", "--seed"],
            ("scan", "today") => &[],
            ("scan", "next-model") => &["--generations", "--marks"],
            ("build" | "scan", kind) => return Err(format!("unknown --kind {kind:?}")),
            (command, _) => return Err(format!("unknown command {command:?}")),
        };
        const ALWAYS: &[&str] = &["--kind", "--dir", "--label", "--json"];
        if let Some(flag) = given
            .iter()
            .find(|f| !ALWAYS.contains(&f.as_str()) && !applies.contains(&f.as_str()))
        {
            return Err(format!(
                "{flag} does not apply to {} --kind {}",
                out.command, out.kind
            ));
        }
        if out.command == "build" {
            out.records = records.ok_or("build needs --records")?;
        } else if out.kind == "next-model" && !(1..=4).contains(&out.generations) {
            return Err("--generations must be 1 to 4 (a device never holds more)".into());
        }
        Ok(out)
    }
}

/// What one scan did and how long each part took.
#[derive(Debug, Default)]
struct ScanReport {
    shards: u64,
    broken_shards: u64,
    records: u64,
    /// Records with no usable `ct` (missing, not base64, too short).
    skipped: u64,
    /// Records the marks of an earlier scan let this one pass over.
    marked: u64,
    opened: u64,
    bytes: u64,
    read: Duration,
    parse: Duration,
    decode: Duration,
    probe: Duration,
    total: Duration,
}

impl ScanReport {
    /// Milliseconds per record for a duration, 0 when nothing was scanned.
    fn per_record_ms(&self, spent: Duration) -> f64 {
        if self.records == 0 {
            0.0
        } else {
            spent.as_secs_f64() * 1000.0 / self.records as f64
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "shards": self.shards,
            "broken_shards": self.broken_shards,
            "records": self.records,
            "skipped": self.skipped,
            "marked": self.marked,
            "opened": self.opened,
            "bytes_read": self.bytes,
            "seconds": {
                "total": self.total.as_secs_f64(),
                "read": self.read.as_secs_f64(),
                "parse": self.parse.as_secs_f64(),
                "decode": self.decode.as_secs_f64(),
                "probe": self.probe.as_secs_f64(),
            },
            "ms_per_record": self.per_record_ms(self.total),
            "minutes_per_100k_records": self.per_record_ms(self.total) * 100_000.0 / 60_000.0,
        })
    }
}

/// Read every shard under `dir` and hand each record to `each`, timing the
/// file read and the JSON parse. A shard that cannot be read, cannot be
/// parsed or is of another kind than `format` is counted and skipped. A
/// `dir` with no pool in it is an error: a mistyped path must not look like
/// a scan of nothing.
fn for_each_record(
    dir: &Path,
    format: &str,
    report: &mut ScanReport,
    mut each: impl FnMut(&Value, &mut ScanReport) -> Result<(), String>,
) -> Result<(), String> {
    if !dir.join("pool").is_dir() {
        return Err(format!(
            "{} holds no pool (no pool/ directory)",
            dir.display()
        ));
    }
    for file in pool::shard_files(dir) {
        report.shards += 1;
        let start = Instant::now();
        let bytes = std::fs::read(&file);
        report.read += start.elapsed();
        let Ok(bytes) = bytes else {
            report.broken_shards += 1;
            continue;
        };
        report.bytes += bytes.len() as u64;
        let start = Instant::now();
        let records = pool::read_shard(&bytes, format);
        report.parse += start.elapsed();
        let Ok(records) = records else {
            report.broken_shards += 1;
            continue;
        };
        for record in &records {
            report.records += 1;
            each(record, report)?;
        }
    }
    Ok(())
}

fn scan_today(dir: &Path, db_path: &Path) -> Result<ScanReport, String> {
    let scanner = today::Scanner::new(db_path, [0x5c; 32])?;
    // Only the bucket list of the rule matters here, not its difficulty.
    let rule = pool::rule_today(0);
    let mut report = ScanReport::default();
    let started = Instant::now();
    for_each_record(dir, pool::FORMAT_TODAY, &mut report, |record, report| {
        if !pool::today_record_is_scannable(record, &rule) {
            report.skipped += 1;
            return Ok(());
        }
        let start = Instant::now();
        if scanner.process(record, 1)? {
            report.opened += 1;
        }
        report.probe += start.elapsed();
        Ok(())
    })?;
    report.total = started.elapsed();
    Ok(report)
}

/// The outcome of a model scan.
struct ModelScan {
    report: ScanReport,
    scanner: model::Scanner,
    /// Marks held after the scan.
    marks: usize,
    /// Marks that were already in the file before the scan.
    marks_loaded: usize,
    /// Why the marks could not be written back, if they could not. The scan
    /// itself is still reported: it took minutes and is not at fault.
    marks_save_error: Option<String>,
}

fn scan_next_model(
    dir: &Path,
    generations: usize,
    marks_path: Option<&Path>,
) -> Result<ModelScan, String> {
    let mut scanner = model::Scanner::new(&[0x5c; 32], generations);
    let mut marks = match marks_path {
        Some(path) => {
            let marks = model::Marks::load(path)?;
            // Find out now, not after the scan, that the file cannot be written.
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .map_err(|e| format!("{}: cannot be written: {e}", path.display()))?;
            marks
        }
        None => model::Marks::default(),
    };
    let marks_loaded = marks.len();
    let mut report = ScanReport::default();
    let started = Instant::now();
    for_each_record(dir, pool::FORMAT_NEXT, &mut report, |record, report| {
        let Some(id) = pool::record_id(record) else {
            report.skipped += 1;
            return Ok(());
        };
        if marks.contains(&id) {
            report.marked += 1;
            return Ok(());
        }
        let start = Instant::now();
        let ct = pool::record_ct(record);
        report.decode += start.elapsed();
        let Some(ct) = ct else {
            report.skipped += 1;
            return Ok(());
        };
        let start = Instant::now();
        let probe = scanner.probe_record(&ct);
        report.probe += start.elapsed();
        match probe {
            model::Probe::NotMine => marks.insert(id),
            model::Probe::Opened { .. } => report.opened += 1,
            model::Probe::Malformed => report.skipped += 1,
        }
        Ok(())
    })?;
    let marks_save_error = marks_path.and_then(|path| marks.save(path).err());
    report.total = started.elapsed();
    Ok(ModelScan {
        report,
        scanner,
        marks: marks.len(),
        marks_loaded,
        marks_save_error,
    })
}

/// Peak resident memory of this process in megabytes (Linux and Android).
fn peak_rss_mb() -> Option<f64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0)
}

fn cpu_model() -> Option<String> {
    let info = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let line = info
        .lines()
        .find(|l| l.starts_with("model name") || l.starts_with("Hardware"))?;
    Some(line.split(':').nth(1)?.trim().to_string())
}

fn micros_each(spent: Duration, count: u64) -> f64 {
    if count == 0 {
        0.0
    } else {
        spent.as_secs_f64() * 1e6 / count as f64
    }
}

fn run(options: &Options) -> Result<Value, String> {
    let mut out = json!({
        "command": options.command,
        "kind": options.kind,
        "label": options.label,
        "cpu": cpu_model(),
        "debug_build": cfg!(debug_assertions),
    });
    match (options.command.as_str(), options.kind.as_str()) {
        ("build", kind) => {
            let started = Instant::now();
            let stats = if kind == "today" {
                pool::build_today(&options.dir, options.records, options.pow_bits)?
            } else {
                pool::build_next(&options.dir, options.records, options.seed)?
            };
            out["build"] = json!({
                "records": stats.records,
                "shards": stats.shards,
                "weeks": stats.weeks,
                "bytes": stats.bytes,
                "seconds": started.elapsed().as_secs_f64(),
            });
        }
        ("scan", "today") => {
            // The scanner's private index, in a directory of its own that
            // is removed when this returns.
            let db_dir = tempfile::tempdir().map_err(|e| format!("temporary directory: {e}"))?;
            out["scan"] = scan_today(&options.dir, &db_dir.path().join("index.db"))?.to_json();
        }
        ("scan", _) => {
            let scan =
                scan_next_model(&options.dir, options.generations, options.marks.as_deref())?;
            let (c, t) = (scan.scanner.counters, scan.scanner.timers);
            out["scan"] = scan.report.to_json();
            out["model"] = json!(true);
            out["generations"] = json!(options.generations);
            out["marks"] = json!(scan.marks);
            out["marks_loaded"] = json!(scan.marks_loaded);
            if let Some(error) = scan.marks_save_error {
                out["marks_save_error"] = json!(error);
            }
            out["backends"] = json!({
                "x25519": model::x25519_backend(), "ml_kem": model::ml_kem_backend(),
            });
            out["counters"] = json!({
                "elligator": c.elligator, "x25519": c.x25519, "mask": c.mask, "kemeleon": c.kemeleon,
                "decaps": c.decaps, "hash": c.hash, "header_attempts": c.header_attempts,
            });
            out["micros_each"] = json!({
                "elligator": micros_each(t.elligator, c.elligator),
                "x25519": micros_each(t.x25519, c.x25519),
                "mask": micros_each(t.mask, c.mask),
                "kemeleon": micros_each(t.kemeleon, c.kemeleon),
                "decaps": micros_each(t.decaps, c.decaps),
                "hash": micros_each(t.hash, c.hash),
                "header_attempts": micros_each(t.header_attempts, c.header_attempts),
            });
            out["seconds_by_primitive"] = json!({
                "elligator": t.elligator.as_secs_f64(), "x25519": t.x25519.as_secs_f64(),
                "mask": t.mask.as_secs_f64(), "kemeleon": t.kemeleon.as_secs_f64(),
                "decaps": t.decaps.as_secs_f64(), "hash": t.hash.as_secs_f64(),
                "header_attempts": t.header_attempts.as_secs_f64(),
            });
        }
        _ => unreachable!("Options::parse admits no other pair"),
    }
    out["peak_rss_mb"] = json!(peak_rss_mb());
    Ok(out)
}

fn main() {
    let options = match Options::parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}\n{USAGE}");
            std::process::exit(2);
        }
    };
    if cfg!(debug_assertions) && options.command == "scan" {
        eprintln!("warning: this is a debug build; its timings mean nothing. Use --release.");
    }
    match run(&options) {
        Ok(result) => {
            let text = serde_json::to_string_pretty(&result).expect("a JSON value serializes");
            println!("{text}");
            if let Some(path) = &options.json {
                if let Err(error) = std::fs::write(path, format!("{text}\n")) {
                    eprintln!("{}: {error}", path.display());
                    std::process::exit(1);
                }
            }
            if let Some(loaded) = result["marks_loaded"].as_u64().filter(|n| *n > 0) {
                eprintln!("note: {loaded} marks were loaded; marked records were not probed, so this is not a cold scan.");
            }
            if let Some(error) = result["marks_save_error"].as_str() {
                eprintln!("error: the scan finished but its marks were not saved: {error}");
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, String> {
        Options::parse(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn arguments_are_checked() {
        let ok = parse(&["build", "--kind", "next", "--dir", "/x", "--records", "5"]).unwrap();
        assert_eq!((ok.records, ok.seed, ok.generations), (5, 1, 3));
        assert!(parse(&[]).is_err());
        let build_without_records = parse(&["build", "--kind", "next", "--dir", "/x"]);
        assert!(build_without_records.unwrap_err().contains("--records"));
        assert!(parse(&[
            "build",
            "--kind",
            "next-model",
            "--dir",
            "/x",
            "--records",
            "5"
        ])
        .is_err());
        assert!(parse(&["scan", "--kind", "next-model"])
            .unwrap_err()
            .contains("--dir"));
        for generations in ["0", "5"] {
            let out = parse(&[
                "scan",
                "--kind",
                "next-model",
                "--dir",
                "/x",
                "--generations",
                generations,
            ]);
            assert!(out.unwrap_err().contains("1 to 4"));
        }
        assert!(parse(&["scan", "--kind", "next-model", "--dir", "/x", "--marks"]).is_err());
        assert!(parse(&[
            "build",
            "--kind",
            "next",
            "--dir",
            "/x",
            "--records",
            "many"
        ])
        .is_err());
        assert!(parse(&["scan", "--kind", "today", "--dir", "/x", "--what"]).is_err());
        assert!(parse(&["sweep", "--kind", "today", "--dir", "/x"]).is_err());
    }

    /// An option that does nothing for the chosen run is refused, so a run
    /// cannot be mislabelled by a flag that was silently ignored.
    #[test]
    fn options_that_do_not_apply_are_refused() {
        for args in [
            &["scan", "--kind", "today", "--dir", "/x", "--marks", "/m"][..],
            &[
                "scan",
                "--kind",
                "today",
                "--dir",
                "/x",
                "--generations",
                "2",
            ],
            &[
                "scan",
                "--kind",
                "next-model",
                "--dir",
                "/x",
                "--records",
                "5",
            ],
            &["scan", "--kind", "next-model", "--dir", "/x", "--seed", "5"],
            &[
                "build",
                "--kind",
                "today",
                "--dir",
                "/x",
                "--records",
                "5",
                "--seed",
                "2",
            ],
            &[
                "build",
                "--kind",
                "next",
                "--dir",
                "/x",
                "--records",
                "5",
                "--pow-bits",
                "2",
            ],
            &[
                "build",
                "--kind",
                "next",
                "--dir",
                "/x",
                "--records",
                "5",
                "--marks",
                "/m",
            ],
        ] {
            assert!(
                parse(args).unwrap_err().contains("does not apply"),
                "{args:?}"
            );
        }
        assert!(parse(&[
            "scan",
            "--kind",
            "next-model",
            "--dir",
            "/x",
            "--marks",
            "/m",
            "--generations",
            "4",
            "--label",
            "l",
            "--json",
            "/j"
        ])
        .is_ok());
        assert!(parse(&[
            "build",
            "--kind",
            "today",
            "--dir",
            "/x",
            "--records",
            "5",
            "--pow-bits",
            "2"
        ])
        .is_ok());
    }

    #[test]
    fn zero_records_scan_reports_zero() {
        let dir = tempfile::tempdir().unwrap();
        pool::build_next(dir.path(), 0, 1).unwrap();
        let scan = scan_next_model(dir.path(), 3, None).unwrap();
        assert_eq!(
            (scan.report.records, scan.report.shards, scan.marks),
            (0, 0, 0)
        );
        assert_eq!(scan.scanner.counters, model::Counters::default());
        let json = scan.report.to_json();
        assert_eq!(json["ms_per_record"], 0.0);
        assert_eq!(json["minutes_per_100k_records"], 0.0);
        let today = scan_today(dir.path(), &dir.path().join("index.db")).unwrap();
        assert_eq!(today.records, 0);
    }

    /// A mistyped `--dir` must not look like a pool with nothing in it.
    #[test]
    fn a_scan_of_a_dir_with_no_pool_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("typo");
        for path in [dir.path(), missing.as_path()] {
            assert!(scan_next_model(path, 3, None)
                .err()
                .unwrap()
                .contains("holds no pool"));
            assert!(scan_today(path, &dir.path().join("index.db"))
                .unwrap_err()
                .contains("holds no pool"));
        }
    }

    /// Pointed at the other kind of pool, a scan reports every shard as
    /// broken and scans nothing, instead of timing records it cannot open.
    #[test]
    fn the_wrong_kind_of_pool_is_reported_not_timed() {
        let (next, today) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let built_next = pool::build_next(next.path(), 6, 1).unwrap();
        let built_today = pool::build_today(today.path(), 6, 4).unwrap();

        let report = scan_today(next.path(), &next.path().join("index.db")).unwrap();
        assert_eq!(report.broken_shards, built_next.shards as u64);
        assert_eq!((report.records, report.opened), (0, 0));

        let scan = scan_next_model(today.path(), 3, None).unwrap();
        assert_eq!(scan.report.broken_shards, built_today.shards as u64);
        assert_eq!(scan.report.records, 0);
        assert_eq!(scan.scanner.counters, model::Counters::default());

        // And the right kind is scanned in full.
        let report = scan_today(today.path(), &today.path().join("index2.db")).unwrap();
        assert_eq!(
            (report.records, report.skipped, report.broken_shards),
            (6, 0, 0)
        );
    }

    #[test]
    fn a_broken_shard_and_a_bad_record_are_skipped_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        pool::build_next(dir.path(), 6, 3).unwrap();
        let week = dir.path().join("pool/w2900");
        std::fs::write(week.join("zz.json"), b"{ this is not json").unwrap();
        let bad = json!({"record_format": "epix-pool-2", "env": [
            {"sign": "a", "ct": "***"},
            {"sign": "b", "ct": "AAAA"},
            {"ct": "AAAA"},
            {"sign": "c"},
        ]});
        std::fs::write(week.join("zy.json"), serde_json::to_vec(&bad).unwrap()).unwrap();
        let scan = scan_next_model(dir.path(), 2, None).unwrap();
        assert_eq!(scan.report.broken_shards, 1);
        assert_eq!(scan.report.records, 10);
        assert_eq!(scan.report.skipped, 4);
        assert_eq!(
            scan.marks, 6,
            "only records that were really probed are marked"
        );
        assert_eq!(scan.scanner.counters.kemeleon, 6 * 8);
    }

    #[test]
    fn todays_scan_counts_the_records_it_cannot_work_on() {
        let dir = tempfile::tempdir().unwrap();
        pool::build_today(dir.path(), 5, 4).unwrap();
        let bad = json!({"record_format": "epix-pool-1", "env": [
            {"sign": "a", "ct": "***"},
            {"sign": "b", "ct": "AAAA"},
            {"ct": "AAAA"},
            {"sign": "c"},
        ]});
        let week = dir.path().join("pool/w2900");
        std::fs::write(week.join("zy.json"), serde_json::to_vec(&bad).unwrap()).unwrap();
        std::fs::write(week.join("zz.json"), b"[1, 2").unwrap();
        let report = scan_today(dir.path(), &dir.path().join("index.db")).unwrap();
        assert_eq!(
            (report.records, report.skipped, report.broken_shards),
            (9, 4, 1)
        );
    }

    #[test]
    fn a_marked_pool_costs_no_kem_work() {
        let dir = tempfile::tempdir().unwrap();
        pool::build_next(dir.path(), 9, 4).unwrap();
        let marks_path = dir.path().join("marks");
        let first = scan_next_model(dir.path(), 3, Some(&marks_path)).unwrap();
        assert_eq!((first.report.records, first.report.marked), (9, 0));
        assert_eq!((first.marks_loaded, first.marks), (0, 9));
        assert_eq!(first.scanner.counters.decaps, 9 * 8 * 3);
        assert_eq!(first.marks_save_error, None);
        // A generation is added (4 held) and the pool is scanned again: the
        // marks are final, so nothing is probed (the rotation run of the
        // gate). This is the model's rule, not yet the real scanner's.
        let second = scan_next_model(dir.path(), 4, Some(&marks_path)).unwrap();
        assert_eq!((second.report.records, second.report.marked), (9, 9));
        assert_eq!((second.marks_loaded, second.marks), (9, 9));
        assert_eq!(second.scanner.counters, model::Counters::default());
    }

    /// A marks file that cannot be written is found before the scan, not
    /// after minutes of work.
    #[test]
    fn a_marks_file_that_cannot_be_written_stops_the_run_before_it_scans() {
        let dir = tempfile::tempdir().unwrap();
        pool::build_next(dir.path(), 2, 4).unwrap();
        let unwritable = dir.path().join("no-such-dir").join("marks");
        let refused = scan_next_model(dir.path(), 1, Some(&unwritable))
            .err()
            .unwrap();
        assert!(refused.contains("cannot be written"), "{refused}");
        // A file that is not marks is refused too.
        let garbage = dir.path().join("garbage");
        std::fs::write(&garbage, [0u8; 17]).unwrap();
        assert!(scan_next_model(dir.path(), 1, Some(&garbage)).is_err());
    }

    #[test]
    fn a_whole_run_reports_what_the_gate_is_stated_in() {
        let (next, today) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let options = |command: &str, kind: &str, dir: &Path| Options {
            command: command.into(),
            kind: kind.into(),
            dir: dir.to_path_buf(),
            records: 4,
            seed: 1,
            pow_bits: 4,
            generations: 3,
            ..Options::default()
        };
        let built = run(&options("build", "next", next.path())).unwrap();
        assert_eq!(built["build"]["records"], 4);
        let scanned = run(&options("scan", "next-model", next.path())).unwrap();
        assert_eq!(scanned["model"], true);
        assert_eq!(scanned["scan"]["records"], 4);
        // The report names the implementations that ran, so a result from
        // another machine says what it measured.
        assert_eq!(scanned["backends"]["x25519"], model::x25519_backend());
        assert_eq!(scanned["backends"]["ml_kem"], model::ml_kem_backend());
        assert!(["avx2", "neon", "portable"].contains(&model::ml_kem_backend()));
        assert_eq!(scanned["counters"]["elligator"], 32);
        assert_eq!(scanned["counters"]["kemeleon"], 32);
        assert_eq!(scanned["counters"]["x25519"], 128);
        assert_eq!(scanned["counters"]["decaps"], 96);
        assert_eq!(scanned["marks_loaded"], 0);
        assert!(scanned.get("marks_save_error").is_none());
        assert!(scanned["scan"]["bytes_read"].as_u64().unwrap() > 4 * 27_000);

        run(&options("build", "today", today.path())).unwrap();
        let scanned = run(&options("scan", "today", today.path())).unwrap();
        assert_eq!(scanned["scan"]["records"], 4);
        assert_eq!(scanned["scan"]["skipped"], 0);
        assert!(scanned.get("model").is_none());
        // Building again into the same place is refused.
        assert!(run(&options("build", "today", today.path()))
            .unwrap_err()
            .contains("already exists"));
    }
}
