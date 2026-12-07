//! Today's scanner, as the node runs it: `epix_envelope::process_record` with
//! the real pairwise engine over a file-backed private index that holds one
//! identity. For a record that is not addressed to the node this is 8 session
//! tag lookups and, per identity, 8 first-contact probes (one Elligator2
//! decode, one X25519, one HKDF and one AEAD attempt each).

use epix_channel::ChannelDb;
use epix_envelope::{process_record, IdentitySecret, ProcessOutcome};
use epix_pairwise_engine::PairwiseEngine;
use serde_json::Value;
use std::path::Path;

pub struct Scanner {
    db: ChannelDb,
    identities: Vec<(i64, IdentitySecret, String)>,
    /// Published bundles the scanner may check a first contact's sender
    /// against (the node reads these from the directory).
    known_bundles: Vec<Value>,
}

impl Scanner {
    /// A node with one identity derived from `seed`, its index at `db_path`.
    pub fn new(db_path: &Path, seed: [u8; 32]) -> Result<Self, String> {
        let db = ChannelDb::open(db_path).map_err(|e| e.to_string())?;
        let xid = "bench-scanner.epix".to_string();
        let id = db
            .upsert_identity(&xid, "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c", 0, None)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            db,
            identities: vec![(id, IdentitySecret::new(seed), xid)],
            known_bundles: Vec::new(),
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn secret(&self) -> &IdentitySecret {
        &self.identities[0].1
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn know_bundle(&mut self, bundle: Value) {
        self.known_bundles.push(bundle);
    }

    /// Run the node's receive path on one record. `true` when a message was
    /// indexed for the scanner's identity.
    pub fn process(&self, record: &Value, now_ms: i64) -> Result<bool, String> {
        let outcomes = process_record(
            &self.db,
            &PairwiseEngine,
            &self.identities,
            record,
            now_ms,
            |xid| {
                self.known_bundles
                    .iter()
                    .filter(|b| b.get("xid").and_then(Value::as_str) == Some(xid))
                    .cloned()
                    .collect()
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(outcomes
            .iter()
            .any(|o| matches!(o, ProcessOutcome::Indexed { .. })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool;

    #[test]
    fn today_pool_scans_with_no_match() {
        let dir = tempfile::tempdir().unwrap();
        pool::build_today(dir.path(), 10, 4).unwrap();
        let scanner = Scanner::new(&dir.path().join("index.db"), [5u8; 32]).unwrap();
        let mut seen = 0;
        for file in pool::shard_files(dir.path()) {
            for record in
                pool::read_shard(&std::fs::read(&file).unwrap(), pool::FORMAT_TODAY).unwrap()
            {
                assert!(!scanner.process(&record, 1).unwrap());
                seen += 1;
            }
        }
        assert_eq!(seen, 10);
    }

    /// The positive control: the same harness delivers a record that IS
    /// addressed to the scanner, so "no match" above is the real receive path
    /// saying no, not a harness that never opens anything.
    #[test]
    fn today_scanner_opens_a_record_addressed_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut scanner = Scanner::new(&dir.path().join("index.db"), [5u8; 32]).unwrap();
        let rule = pool::rule_today(4);
        let sender = IdentitySecret::new([6u8; 32]);
        let sender_db = ChannelDb::memory().unwrap();
        let to_scanner = pool::signed_bundle(scanner.secret(), "bench-scanner.epix");
        let (_, record) = pool::seal_today(
            &sender_db,
            &sender,
            "bench-sender.epix",
            &to_scanner,
            20_300,
            &rule,
            "hello",
        )
        .unwrap();
        // Without the sender's published bundle the first contact is not
        // trusted; with it, the message is indexed.
        assert!(!scanner.process(&record, 1).unwrap());
        scanner.know_bundle(pool::signed_bundle(&sender, "bench-sender.epix"));
        assert!(scanner.process(&record, 1).unwrap());
    }

    #[test]
    fn a_record_with_no_usable_ct_is_no_match_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(&dir.path().join("index.db"), [5u8; 32]).unwrap();
        for record in [
            serde_json::json!({}),
            serde_json::json!({"sign": "x"}),
            serde_json::json!({"sign": "x", "ct": "***"}),
            serde_json::json!({"sign": "x", "ct": "AAAA"}),
        ] {
            assert!(!scanner.process(&record, 1).unwrap());
        }
    }
}
