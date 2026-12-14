//! Pools on disk for the scan benchmark: build them, then read them back one
//! shard at a time.
//!
//! Layout is the node's own: `<dir>/pool/w<week>/<xx>.json`, each file one
//! container `{"record_format": ..., "env": [records]}`.
//!
//! Two kinds:
//!
//! - **today**: real `epix-pool-1` records made by the real send path (real
//!   engine, proof of work, signature), 8192-byte `ct`, sealed to a throwaway
//!   recipient, so none is addressed to the scanner.
//! - **next**: records in the same container shape with a 20480-byte random
//!   `ct`. The v0.7 layout does not exist in code yet. A record for someone
//!   else is random to the scanner by design, so random bytes are the honest
//!   stand-in for "100,000 records, none addressed to this node".

use base64::Engine as _;
use epix_channel::ChannelDb;
use epix_content::pool::{self, PoolRule};
use epix_envelope::{prepare_multi_scheduled, Dest, Engine, IdentitySecret};
use epix_pairwise_engine::PairwiseEngine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The smallest padding bucket of today's pool.
pub const TODAY_BUCKET: usize = 8192;
/// The smallest padding bucket after v0.7 (spec 14.4).
pub const NEXT_BUCKET: usize = 20480;
/// The container marker of a built pool, by kind.
pub const FORMAT_TODAY: &str = pool::POOL_RECORD_FORMAT;
pub const FORMAT_NEXT: &str = "epix-pool-2";
/// A week is closed when it holds this share of what its shards could hold
/// at most, or earlier, as soon as a record falls into a shard that is full.
/// Records fall into shards at random (`tag[0] % fanout`), so some shards
/// fill before others; a real pool evicts what does not fit. No shard file
/// is ever larger than the rule's `max_shard_bytes`.
const SHARD_FILL: f64 = 0.75;
pub const MAX_SHARD_BYTES: usize = 6_000_000;
const FANOUT: u16 = 16;
/// First week of a built pool. Any week works; this one is in the past.
const FIRST_WEEK: i64 = 2900;
const MS_PER_DAY: i64 = 86_400_000;
/// A well-formed address for the `author` field of synthetic records.
const SYNTHETIC_AUTHOR: &str = "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BuildStats {
    pub records: usize,
    pub shards: usize,
    pub weeks: usize,
    pub bytes: u64,
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The rule today's records are made under. `pow_bits` is lowered for the
/// benchmark: the scan does not check the proof of work (ingest does), and 20
/// bits for every one of 100,000 records would take hours to build.
pub fn rule_today(pow_bits: u32) -> PoolRule {
    PoolRule {
        dir: "pool".into(),
        class: pool::POOL_RECORD_FORMAT.into(),
            channel: String::new(),
        since_week: 0,
        fanout: FANOUT,
        pow_bits,
        pad_buckets: vec![TODAY_BUCKET, 32768, 131072],
        max_record_bytes: 200_000,
        max_shard_bytes: MAX_SHARD_BYTES,
        newest_first: true,
        rln_required: false,
        retention_weeks: 0,
    }
}

/// Deterministic bytes from a seed and a counter (BLAKE3 in XOF mode). The
/// pool is the same for the same seed, so two runs scan identical input.
pub fn fill(seed: u64, counter: u64, out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"epix scan benchmark pool v1");
    hasher.update(&seed.to_le_bytes());
    hasher.update(&counter.to_le_bytes());
    hasher.finalize_xof().fill(out);
}

fn seed32(seed: u64, counter: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    fill(seed, counter, &mut out);
    out
}

/// An upper bound on the stored size of one record with a `bucket`-byte
/// `ct`: its base64 plus the other fields and the JSON around them.
fn stored_record_bytes(bucket: usize) -> usize {
    bucket.div_ceil(3) * 4 + 400
}

/// Collects records per shard and writes each week when it is complete, so at
/// most one week of records is in memory.
struct ShardWriter {
    dir: PathBuf,
    record_format: &'static str,
    per_week: usize,
    /// The most records one shard file may hold and stay under the cap.
    per_shard: usize,
    week: i64,
    in_week: usize,
    shards: BTreeMap<String, Vec<Value>>,
    stats: BuildStats,
}

impl ShardWriter {
    /// A writer for a new pool under `dir`. Refuses a `dir` that already
    /// holds one: a scan would count the old shards with the new.
    fn new(
        dir: &Path,
        record_format: &'static str,
        stored_record_bytes: usize,
        max_shard_bytes: usize,
    ) -> Result<Self, String> {
        let root = dir.join("pool");
        if root.exists() {
            return Err(format!(
                "{} already exists: build into an empty directory",
                root.display()
            ));
        }
        std::fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        let per_shard = (max_shard_bytes / stored_record_bytes).max(1);
        let mean = ((per_shard as f64 * SHARD_FILL) as usize).max(1);
        Ok(Self {
            dir: dir.to_path_buf(),
            record_format,
            per_week: mean * FANOUT as usize,
            per_shard,
            week: FIRST_WEEK,
            in_week: 0,
            shards: BTreeMap::new(),
            stats: BuildStats::default(),
        })
    }

    /// The day the next record is stamped with.
    fn epoch(&self) -> i64 {
        self.week * 7 + (self.in_week % 7) as i64
    }

    /// Whether the shard at `shard_path` can take one more record this week.
    fn has_room(&self, shard_path: &str) -> bool {
        self.shards.get(shard_path).map_or(0, Vec::len) < self.per_shard
    }

    /// Close the current week and start the next one.
    fn next_week(&mut self) -> Result<(), String> {
        self.flush()
    }

    /// Add a record made for the current week (`epoch()`) whose shard has
    /// room (`has_room`).
    fn push(&mut self, shard_path: String, record: Value) -> Result<(), String> {
        debug_assert!(self.has_room(&shard_path));
        self.shards.entry(shard_path).or_default().push(record);
        self.in_week += 1;
        self.stats.records += 1;
        if self.in_week == self.per_week {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        if self.shards.is_empty() {
            return Ok(());
        }
        for (path, records) in std::mem::take(&mut self.shards) {
            let file = self.dir.join(&path);
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            let container =
                json!({ "record_format": self.record_format, pool::POOL_RECORDS_KEY: records });
            let bytes = serde_json::to_vec(&container).map_err(|e| e.to_string())?;
            std::fs::write(&file, &bytes).map_err(|e| format!("{}: {e}", file.display()))?;
            self.stats.shards += 1;
            self.stats.bytes += bytes.len() as u64;
        }
        self.stats.weeks += 1;
        self.week += 1;
        self.in_week = 0;
        Ok(())
    }

    fn finish(mut self) -> Result<BuildStats, String> {
        self.flush()?;
        Ok(self.stats)
    }
}

/// A published v3 bundle for `seed` under `xid`, signed by a fresh auth key,
/// as the node publishes it.
pub fn signed_bundle(secret: &IdentitySecret, xid: &str) -> Value {
    let auth_key = epix_crypt::new_seed();
    let mut bundle = PairwiseEngine.publish_bundle(secret, xid);
    bundle["auth"] =
        json!(epix_crypt::privatekey_to_address(&auth_key).expect("fresh key has an address"));
    let payload = epix_pairwise_engine::keys::bundle_auth_payload(&bundle)
        .expect("bundle has every signed field");
    bundle["auth_sig"] =
        json!(epix_crypt::sign_keccak(&payload, &auth_key).expect("fresh key signs"));
    bundle
}

/// One real `epix-pool-1` record from `sender` to the device behind
/// `recipient_bundle`, stamped with day `epoch`. Nothing is written to `db`:
/// the send is prepared, not committed.
pub fn seal_today(
    db: &ChannelDb,
    sender: &IdentitySecret,
    sender_xid: &str,
    recipient_bundle: &Value,
    epoch: i64,
    rule: &PoolRule,
    text: &str,
) -> Result<(String, Value), String> {
    let dests = [Dest {
        bundle: recipient_bundle.clone(),
    }];
    let now_ms = epoch * MS_PER_DAY + 1;
    let prepared = prepare_multi_scheduled(
        db,
        &PairwiseEngine,
        1,
        sender,
        sender_xid,
        &[],
        &dests,
        epix_envelope::new_conv_id(),
        "scan benchmark",
        text,
        epix_envelope::DEFAULT_APP,
        now_ms,
        now_ms,
        rule,
        false,
    )
    .map_err(|e| e.to_string())?;
    Ok((prepared.commit.shard_path, prepared.commit.record))
}

/// Build a pool of `records` real `epix-pool-1` records under `dir`.
pub fn build_today(dir: &Path, records: usize, pow_bits: u32) -> Result<BuildStats, String> {
    let rule = rule_today(pow_bits);
    let db = ChannelDb::memory().map_err(|e| e.to_string())?;
    let sender = IdentitySecret::new(seed32(1, 0));
    let recipient = IdentitySecret::new(seed32(1, 1));
    let bundle = signed_bundle(&recipient, "bench-recipient.epix");
    let mut writer = ShardWriter::new(
        dir,
        FORMAT_TODAY,
        stored_record_bytes(TODAY_BUCKET),
        MAX_SHARD_BYTES,
    )?;
    for _ in 0..records {
        // The send path draws the routing tag, so the shard is known only
        // after sealing. A record that lands in a full shard is sealed
        // again for the next week.
        loop {
            let (path, record) = seal_today(
                &db,
                &sender,
                "bench-sender.epix",
                &bundle,
                writer.epoch(),
                &rule,
                "x",
            )?;
            if writer.has_room(&path) {
                writer.push(path, record)?;
                break;
            }
            writer.next_week()?;
        }
    }
    writer.finish()
}

/// Build a pool of `records` synthetic v0.7-sized records under `dir`.
pub fn build_next(dir: &Path, records: usize, seed: u64) -> Result<BuildStats, String> {
    build_next_capped(dir, records, seed, MAX_SHARD_BYTES)
}

/// [`build_next`] with the shard cap as a parameter, so a test can fill
/// several weeks without writing a hundred megabytes.
pub fn build_next_capped(
    dir: &Path,
    records: usize,
    seed: u64,
    max_shard_bytes: usize,
) -> Result<BuildStats, String> {
    let shard_of = |epoch: i64, tag: &[u8; 32]| {
        format!(
            "pool/w{}/{:02x}.json",
            pool::week_of(epoch),
            pool::shard_sub(tag, FANOUT)
        )
    };
    let mut writer = ShardWriter::new(
        dir,
        FORMAT_NEXT,
        stored_record_bytes(NEXT_BUCKET),
        max_shard_bytes,
    )?;
    let mut ct = vec![0u8; NEXT_BUCKET];
    for i in 0..records as u64 {
        let tag = seed32(seed, i * 3);
        if !writer.has_room(&shard_of(writer.epoch(), &tag)) {
            writer.next_week()?;
        }
        let epoch = writer.epoch();
        fill(seed, i * 3 + 1, &mut ct);
        let mut sign = [0u8; 65];
        fill(seed, i * 3 + 2, &mut sign);
        let record = json!({
            "v": 2,
            "epoch": epoch,
            "tag": b64(&tag),
            "ct": b64(&ct),
            "pow": i,
            "author": SYNTHETIC_AUTHOR,
            "sign": b64(&sign),
        });
        writer.push(shard_of(epoch, &tag), record)?;
    }
    writer.finish()
}

/// Every shard file under `<dir>/pool`, in path order.
pub fn shard_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(weeks) = std::fs::read_dir(dir.join("pool")) else {
        return files;
    };
    for week in weeks.flatten() {
        let Ok(shards) = std::fs::read_dir(week.path()) else {
            continue;
        };
        for shard in shards.flatten() {
            let path = shard.path();
            if path.extension().is_some_and(|ext| ext == "json") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// The records of one shard file. `Err` when the bytes are not a JSON
/// container of the `expected` kind; the caller counts it and goes on. The
/// kind is checked so that a scan pointed at the wrong pool says so, instead
/// of timing records it can never open.
pub fn read_shard(bytes: &[u8], expected: &str) -> Result<Vec<Value>, String> {
    let container: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let Value::Object(mut container) = container else {
        return Err("not a container".into());
    };
    match container.get("record_format").and_then(Value::as_str) {
        Some(format) if format == expected => {}
        other => return Err(format!("record_format {other:?}, expected {expected:?}")),
    }
    // Taken out, not cloned: a copy of a 6 MB shard would be timed as parsing.
    match container.remove(pool::POOL_RECORDS_KEY) {
        Some(Value::Array(records)) => Ok(records),
        _ => Err("no records array".into()),
    }
}

/// Whether a record has the outer shape today's scanner can work on: a
/// signature, and a `ct` whose base64 length is one of today's buckets. The
/// receive path treats anything else as "not mine" without a word, so the
/// benchmark counts it instead of timing it.
pub fn today_record_is_scannable(record: &Value, rule: &PoolRule) -> bool {
    let Some(ct) = record.get("ct").and_then(Value::as_str) else {
        return false;
    };
    record.get("sign").is_some_and(Value::is_string)
        && rule
            .pad_buckets
            .iter()
            .any(|bucket| ct.len() == bucket.div_ceil(3) * 4)
}

/// The decoded `ct` of a record, or `None` when it is missing or not base64.
pub fn record_ct(record: &Value) -> Option<Vec<u8>> {
    let text = record.get("ct")?.as_str()?;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// The 16-byte id the node keys a record by: a BLAKE3 prefix of its signature.
pub fn record_id(record: &Value) -> Option<[u8; 16]> {
    let sign = record.get("sign")?.as_str()?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&blake3::hash(sign.as_bytes()).as_bytes()[..16]);
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_pool_has_the_asked_count_and_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let stats = build_next(dir.path(), 50, 7).unwrap();
        assert_eq!(stats.records, 50);
        let files = shard_files(dir.path());
        assert_eq!(files.len(), stats.shards);
        let mut seen = 0;
        let mut ids = std::collections::HashSet::new();
        for file in &files {
            for record in read_shard(&std::fs::read(file).unwrap(), FORMAT_NEXT).unwrap() {
                assert_eq!(record_ct(&record).unwrap().len(), NEXT_BUCKET);
                assert!(
                    ids.insert(record_id(&record).unwrap()),
                    "record ids are distinct"
                );
                seen += 1;
            }
        }
        assert_eq!(seen, 50);
        // Spec 14.4: a 20480-byte record is about 27.6 KB stored.
        let per_record = stats.bytes as f64 / 50.0;
        assert!(
            (27_300.0..27_900.0).contains(&per_record),
            "{per_record} bytes per stored record"
        );
    }

    #[test]
    fn the_same_seed_builds_the_same_pool() {
        let (a, b, c) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        build_next(a.path(), 20, 7).unwrap();
        build_next(b.path(), 20, 7).unwrap();
        build_next(c.path(), 20, 8).unwrap();
        let read = |dir: &Path| -> Vec<Vec<u8>> {
            shard_files(dir)
                .iter()
                .map(|f| std::fs::read(f).unwrap())
                .collect()
        };
        assert_eq!(read(a.path()), read(b.path()));
        assert_ne!(read(a.path()), read(c.path()));
    }

    #[test]
    fn a_pool_larger_than_one_week_spans_weeks_and_keeps_every_shard_under_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        // A small cap, so that several weeks are a few megabytes: 1.2 MB
        // holds 43 records, and a week closes at 16 x 32 = 512 records or
        // when one shard is full, whichever comes first.
        let cap = 1_200_000;
        let stats = build_next_capped(dir.path(), 1100, 1, cap).unwrap();
        assert_eq!(stats.records, 1100);
        assert!((3..=6).contains(&stats.weeks), "{} weeks", stats.weeks);
        let files = shard_files(dir.path());
        assert_eq!(files.len(), stats.shards);
        let mut seen = 0;
        for file in &files {
            let bytes = std::fs::read(file).unwrap();
            assert!(
                bytes.len() <= cap,
                "{} is {} bytes, over the rule's shard cap",
                file.display(),
                bytes.len()
            );
            let week: i64 = file
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()[1..]
                .parse()
                .unwrap();
            for record in read_shard(&bytes, FORMAT_NEXT).unwrap() {
                assert_eq!(pool::week_of(record["epoch"].as_i64().unwrap()), week);
                seen += 1;
            }
        }
        assert_eq!(seen, 1100);
    }

    /// The per-shard record limit is computed from an upper bound on the
    /// stored size of a record. Check that it is one, for both kinds.
    #[test]
    fn a_stored_record_is_within_the_bound_the_cap_is_computed_from() {
        assert_eq!(MAX_SHARD_BYTES / stored_record_bytes(NEXT_BUCKET), 216);
        assert_eq!(MAX_SHARD_BYTES / stored_record_bytes(TODAY_BUCKET), 529);
        let container = br#"{"env":[],"record_format":"epix-pool-1"}"#.len() as u64;
        let (next, today) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for (stats, bucket) in [
            (build_next(next.path(), 40, 1).unwrap(), NEXT_BUCKET),
            (build_today(today.path(), 40, 4).unwrap(), TODAY_BUCKET),
        ] {
            let per_record = (stats.bytes - stats.shards as u64 * container) as f64 / 40.0;
            let bound = stored_record_bytes(bucket) as f64;
            assert!(
                per_record <= bound,
                "{per_record} bytes stored, bound {bound}"
            );
            assert!(
                per_record > bound - 400.0,
                "{per_record} bytes stored, bound {bound}"
            );
        }
    }

    #[test]
    fn zero_records_build_an_empty_pool() {
        let (next, today) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert_eq!(
            build_next(next.path(), 0, 1).unwrap(),
            BuildStats::default()
        );
        assert!(shard_files(next.path()).is_empty());
        assert!(
            next.path().join("pool").is_dir(),
            "an empty pool is still a pool"
        );
        assert_eq!(
            build_today(today.path(), 0, 4).unwrap(),
            BuildStats::default()
        );
    }

    #[test]
    fn building_into_a_dir_that_already_holds_a_pool_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        build_next(dir.path(), 3, 1).unwrap();
        let before = shard_files(dir.path());
        assert!(build_next(dir.path(), 1, 2)
            .unwrap_err()
            .contains("already exists"));
        assert!(build_today(dir.path(), 1, 4)
            .unwrap_err()
            .contains("already exists"));
        assert_eq!(
            shard_files(dir.path()),
            before,
            "the first pool is untouched"
        );
    }

    #[test]
    fn today_pool_holds_real_records_the_node_would_admit() {
        let dir = tempfile::tempdir().unwrap();
        let rule = rule_today(4);
        let stats = build_today(dir.path(), 12, 4).unwrap();
        assert_eq!(stats.records, 12);
        let mut seen = 0;
        for file in shard_files(dir.path()) {
            for record in read_shard(&std::fs::read(&file).unwrap(), FORMAT_TODAY).unwrap() {
                assert!(today_record_is_scannable(&record, &rule));
                assert_eq!(record_ct(&record).unwrap().len(), TODAY_BUCKET);
                let epoch = record["epoch"].as_i64().unwrap();
                pool::verify_pool_record(
                    &record,
                    &rule,
                    pool::week_of(epoch),
                    (epoch + 1) * MS_PER_DAY,
                )
                .expect("a real record passes the node's ingest check");
                seen += 1;
            }
        }
        assert_eq!(seen, 12);
    }

    #[test]
    fn a_file_that_is_not_a_container_is_an_error_not_a_panic() {
        assert!(read_shard(b"not json", FORMAT_TODAY).is_err());
        assert!(read_shard(b"{\"record_format\":\"epix-pool-1\"}", FORMAT_TODAY).is_err());
        assert!(read_shard(b"[]", FORMAT_TODAY).is_err());
        assert!(
            read_shard(b"{\"env\":[]}", FORMAT_TODAY).is_err(),
            "no kind named"
        );
        assert_eq!(record_ct(&json!({"ct": "***"})), None);
        assert_eq!(record_ct(&json!({"ct": 5})), None);
        assert_eq!(record_id(&json!({})), None);
    }

    #[test]
    fn a_shard_of_the_other_kind_is_refused() {
        let today = br#"{"record_format":"epix-pool-1","env":[{"sign":"a"}]}"#;
        let next = br#"{"record_format":"epix-pool-2","env":[{"sign":"a"}]}"#;
        assert_eq!(read_shard(today, FORMAT_TODAY).unwrap().len(), 1);
        assert_eq!(read_shard(next, FORMAT_NEXT).unwrap().len(), 1);
        assert!(read_shard(today, FORMAT_NEXT)
            .unwrap_err()
            .contains("expected"));
        assert!(read_shard(next, FORMAT_TODAY)
            .unwrap_err()
            .contains("expected"));
    }

    #[test]
    fn only_a_record_with_a_signature_and_a_bucket_sized_ct_is_scannable_today() {
        let rule = rule_today(4);
        let ct = |len: usize| b64(&vec![0u8; len]);
        assert!(today_record_is_scannable(
            &json!({"sign": "s", "ct": ct(8192)}),
            &rule
        ));
        assert!(today_record_is_scannable(
            &json!({"sign": "s", "ct": ct(32768)}),
            &rule
        ));
        for bad in [
            json!({"sign": "s", "ct": ct(NEXT_BUCKET)}),
            // 8191 bytes encode to the same length as 8192; 8189 do not.
            json!({"sign": "s", "ct": ct(8189)}),
            json!({"sign": "s", "ct": 5}),
            json!({"sign": "s"}),
            json!({"ct": ct(8192)}),
            json!({"sign": 1, "ct": ct(8192)}),
            json!({}),
        ] {
            assert!(!today_record_is_scannable(&bad, &rule));
        }
    }
}
