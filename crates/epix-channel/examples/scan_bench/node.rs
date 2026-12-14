//! The node's scanner: `epix_envelope::scan_batch`, the pass every shard of a
//! pool goes through, with the real engine over a file-backed private index
//! that holds one identity.
//!
//! For a record that is not addressed to the node this is 8 session tag
//! lookups, two mark lookups and 8 first-contact probes with every held
//! generation. The marks of a shard's records are written together. A record
//! that carries a mark costs the lookups and nothing else.

use epix_channel::{ChannelDb, IdentityDb};
use epix_content::pool;
use epix_envelope::{
    record_id, scan_batch, Engine, HeldPrekey, IdentitySecret, LocalIdentity, ProcessContext,
    ProcessOutcome,
};
use epix_pairwise_engine::PairwiseEngine;
use serde_json::{json, Value};
use std::path::Path;

/// The channel the scanned pool is bound to. Any address does: a synthetic
/// record opens in none.
pub const CHANNEL: &str = "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa";
const XID: &str = "bench-scanner.epix";
/// The expiry week written into the scanner's bundles.
pub const EXP_WEEK: i64 = 3_016;

pub struct Scanner {
    db: ChannelDb,
    /// Where a node keeps consumed openers. A synthetic pool has none.
    identity_db: IdentityDb,
    identity_id: i64,
    identities: Vec<LocalIdentity>,
    /// The signed bundle of each generation, oldest first.
    #[cfg_attr(not(test), allow(dead_code))]
    pub bundles: Vec<Value>,
}

impl Scanner {
    /// A node with one identity derived from `seed` that holds `generations`
    /// prekey generations, its index at `db_path`. An index that an earlier
    /// scan wrote keeps its marks.
    pub fn new(db_path: &Path, seed: [u8; 32], generations: usize) -> Result<Self, String> {
        let db = ChannelDb::open(db_path).map_err(|e| e.to_string())?;
        let identity_id = db
            .upsert_identity(XID, CHANNEL, 0, None)
            .map_err(|e| e.to_string())?;
        let engine = PairwiseEngine;
        let secret = IdentitySecret::new(seed);
        let mut held = Vec::new();
        let mut bundles = Vec::new();
        for pk_idx in 1..=generations as u32 {
            let mut random = seed;
            random[0] ^= pk_idx as u8;
            let prekey = engine.new_prekey(&secret, &random, pk_idx);
            let mut bundle =
                engine.build_bundle(&secret, XID, &prekey, pk_idx, EXP_WEEK, &[0x5c; 16]);
            let key = epix_crypt::new_seed();
            bundle["auth"] = json!(epix_crypt::privatekey_to_address(&key)
                .map_err(|e| format!("auth address: {e}"))?);
            let payload = engine
                .bundle_auth_payload(&bundle)
                .ok_or("a built bundle has every signed field")?;
            bundle["auth_sig"] =
                json!(epix_crypt::sign_keccak(&payload, &key)
                    .map_err(|e| format!("auth sign: {e}"))?);
            let info = engine
                .bundle_info(&bundle)
                .ok_or("a built bundle is well formed")?;
            held.push((
                HeldPrekey {
                    pk_idx,
                    secret: prekey,
                    bundle_hash: info.hash,
                },
                EXP_WEEK,
            ));
            bundles.push(bundle);
        }
        let identities = vec![LocalIdentity::new(&engine, identity_id, secret, XID, &held)];
        Ok(Self {
            db,
            identity_db: IdentityDb::memory().map_err(|e| e.to_string())?,
            identity_id,
            identities,
            bundles,
        })
    }

    /// Whether the record carries the "no first contact for me" mark.
    pub fn is_marked(&self, record: &Value) -> Result<bool, String> {
        let Some(sign) = record.get("sign").and_then(Value::as_str) else {
            return Ok(false);
        };
        self.db
            .no_first_contact(&record_id(sign), self.identity_id)
            .map_err(|e| e.to_string())
    }

    /// The node's pass over the records of one shard file. Returns how many
    /// messages it stored.
    ///
    /// The gate is stated for records that every held generation covers. A
    /// built pool spans more weeks than a generation does, so every
    /// generation is moved onto the week of the shard first: each record is
    /// tried with all of them, which is the most a node ever does.
    pub fn scan(&mut self, records: &[Value]) -> Result<usize, String> {
        let epoch = records
            .iter()
            .find_map(|record| record.get("epoch").and_then(Value::as_i64));
        if let Some(epoch) = epoch {
            let week = pool::week_of(epoch);
            for generation in &mut self.identities[0].generations {
                generation.exp_week = week;
            }
        }
        // No bundle is published and no peer is known: nothing a synthetic
        // record holds gets that far.
        let ctx = ProcessContext {
            channel: CHANNEL,
            now_ms: 1,
            resolve_bundle: |_: &str| Vec::new(),
            peer_active: |_: &str, _: &str| None,
        };
        let outcomes = scan_batch(
            &self.db,
            &self.identity_db,
            &PairwiseEngine,
            &self.identities,
            records,
            &ctx,
            || (),
        )
        .map_err(|e| e.to_string())?;
        Ok(outcomes
            .iter()
            .filter(|outcome| matches!(outcome, ProcessOutcome::Indexed { .. }))
            .count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epix_content::pool::PoolRule;
    use epix_envelope::{Dest, SendRequest};

    const MS_PER_DAY: i64 = 86_400_000;
    /// Day 21,000, in week 3,000: the bundles are valid then.
    const NOW: i64 = 21_000 * MS_PER_DAY + 1;

    fn rule() -> PoolRule {
        PoolRule::parse(&json!({
            "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16, "pow_bits": 4,
            "pad_buckets": [20480, 40960, 131072], "max_record_bytes": 200000,
            "max_shard_bytes": 6000000
        }))
        .unwrap()
        .bound_to(CHANNEL)
        .unwrap()
    }

    /// A real record from a throwaway sender to the device behind `bundle`.
    fn sealed_to(bundle: &Value, conv: u8) -> Value {
        let engine = PairwiseEngine;
        let sender = IdentitySecret::new([6u8; 32]);
        let db = ChannelDb::memory().unwrap();
        let identity_id = db
            .upsert_identity("bench-sender.epix", "epix1sender", 0, None)
            .unwrap();
        let members = vec!["bench-sender.epix".to_string()];
        epix_envelope::send(
            &db,
            &engine,
            &SendRequest {
                identity_id,
                id_secret: &sender,
                my_xid: "bench-sender.epix",
                my_inst: &[6u8; 16],
                members: &members,
                dests: &[Dest::open(&engine, bundle).unwrap()],
                conv_id: [conv; 16],
                subject: "scan benchmark",
                body: "hello",
                now_ms: NOW,
                next_attempt_ms: NOW,
                rule: &rule(),
                record_own: true,
                mail_origin: None,
                rln_prover: None,
            },
        )
        .unwrap()
        .record
    }

    /// The positive control: a record sealed to any generation the scanner
    /// holds is not ruled out, so a mark on a synthetic record is the real
    /// probe saying no, not a harness that never opens anything. (It is not
    /// stored either: the sender has published no bundle here.)
    #[test]
    fn the_scanner_finds_a_record_sealed_to_it_and_rules_out_any_other() {
        let dir = tempfile::tempdir().unwrap();
        let mut scanner = Scanner::new(&dir.path().join("index.db"), [5u8; 32], 3).unwrap();
        let mut other = Scanner::new(&dir.path().join("other.db"), [7u8; 32], 3).unwrap();
        assert_eq!(scanner.bundles.len(), 3);
        for (at, bundle) in scanner.bundles.clone().iter().enumerate() {
            let record = sealed_to(bundle, at as u8);
            let batch = std::slice::from_ref(&record);
            assert_eq!(scanner.scan(batch).unwrap(), 0);
            assert!(
                !scanner.is_marked(&record).unwrap(),
                "generation {}",
                at + 1
            );
            assert_eq!(other.scan(batch).unwrap(), 0);
            assert!(other.is_marked(&record).unwrap());
        }
    }

    #[test]
    fn a_record_with_no_usable_ct_is_nobodys_and_gets_no_mark() {
        let dir = tempfile::tempdir().unwrap();
        let mut scanner = Scanner::new(&dir.path().join("index.db"), [5u8; 32], 1).unwrap();
        for record in [
            json!({}),
            json!({"sign": "x"}),
            json!({"sign": "x", "ct": "***"}),
            json!({"sign": "x", "ct": "AAAA"}),
        ] {
            assert_eq!(scanner.scan(std::slice::from_ref(&record)).unwrap(), 0);
            assert!(!scanner.is_marked(&record).unwrap());
        }
    }
}
