//! What the node-level channel tests share: a pool of the channel class, and a
//! device that has published its keys and can seal and open records.

#![allow(dead_code)]

use epix_channel::{ChannelDb, IdentityDb};
use epix_content::pool::{self, PoolRule};
use epix_envelope::{
    Dest, Engine, HeldPrekey, IdentitySecret, LocalIdentity, MailOrigin, PreparedSend,
    ProcessContext, ProcessOutcome, SendRequest, SendResult,
};
use epix_pairwise_engine::PairwiseEngine;
use serde_json::{json, Value};

/// The `pool` rule of a channel xite, as its root declares it.
pub fn channel_pool_rule(pow_bits: u32) -> Value {
    json!({
        "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16,
        "pow_bits": pow_bits, "pad_buckets": [20480, 40960, 131072],
        "max_record_bytes": 200000, "max_shard_bytes": 6_000_000,
        "sync_order": "newest_first"
    })
}

/// The root content of a xite at `address` that declares a channel pool.
pub fn channel_root(address: &str, pow_bits: u32) -> Value {
    json!({ "address": address, "pool": { "channels": channel_pool_rule(pow_bits) } })
}

/// One device of one name: its keys, its published bundle and its private
/// files.
pub struct Device {
    pub xid: String,
    pub secret: IdentitySecret,
    pub inst: [u8; 16],
    pub bundle: Value,
    /// The generations it holds, each with its expiry week.
    pub held: Vec<(HeldPrekey, i64)>,
    pub db: ChannelDb,
    pub identity_db: IdentityDb,
    pub id: i64,
}

impl Device {
    /// A device whose seed is `seed_byte` repeated, with one prekey generation
    /// that is valid at `now_ms`, and a signed bundle for it.
    pub fn new(engine: &PairwiseEngine, seed_byte: u8, xid: &str, now_ms: i64) -> Self {
        let secret = IdentitySecret::new([seed_byte; 32]);
        let inst = [seed_byte; 16];
        let exp = pool::week_of(pool::epoch_now(now_ms)) + 16;
        let random = [seed_byte ^ 0x5A; 32];
        let prekey = engine.new_prekey(&secret, &random, 1);
        let mut bundle = engine.build_bundle(&secret, xid, &prekey, 1, exp, &inst);
        let key = epix_crypt::new_seed();
        bundle["auth"] = json!(epix_crypt::privatekey_to_address(&key).unwrap());
        let payload = engine.bundle_auth_payload(&bundle).unwrap();
        bundle["auth_sig"] = json!(epix_crypt::sign_keccak(&payload, &key).unwrap());
        assert!(engine.verify_bundle(&bundle));
        let hash = engine.bundle_info(&bundle).unwrap().hash;
        let db = ChannelDb::memory().unwrap();
        let identity_db = IdentityDb::memory().unwrap();
        let auth = format!("epix1{seed_byte}");
        let id = db.upsert_identity(xid, &auth, 0, None).unwrap();
        identity_db.upsert_identity(xid, &auth, 0, None).unwrap();
        Device {
            xid: xid.into(),
            secret,
            inst,
            bundle,
            held: vec![(
                HeldPrekey {
                    pk_idx: 1,
                    secret: prekey,
                    bundle_hash: hash,
                },
                exp,
            )],
            db,
            identity_db,
            id,
        }
    }

    /// The device's identity key, hex.
    pub fn ik(&self, engine: &PairwiseEngine) -> String {
        hex::encode(engine.identity_key(&self.secret))
    }

    pub fn local(&self, engine: &PairwiseEngine) -> Vec<LocalIdentity> {
        vec![LocalIdentity::new(
            engine,
            self.id,
            self.secret.clone(),
            &self.xid,
            &self.held,
        )]
    }

    /// Seal one record to the devices behind `to`, without storing it.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &self,
        engine: &PairwiseEngine,
        members: &[String],
        to: &[&Value],
        conv: [u8; 16],
        subject: &str,
        body: &str,
        now_ms: i64,
        rule: &PoolRule,
        record_own: bool,
        mail_origin: Option<&MailOrigin>,
    ) -> PreparedSend {
        let dests: Vec<Dest> = to
            .iter()
            .map(|bundle| Dest::open(engine, bundle).unwrap())
            .collect();
        epix_envelope::prepare_send(
            &self.db,
            engine,
            &SendRequest {
                identity_id: self.id,
                id_secret: &self.secret,
                my_xid: &self.xid,
                my_inst: &self.inst,
                members,
                dests: &dests,
                conv_id: conv,
                subject,
                body,
                now_ms,
                next_attempt_ms: now_ms,
                rule,
                record_own,
                mail_origin,
                rln_prover: None,
            },
        )
        .unwrap()
    }

    /// Seal one record to the devices behind `to` and store it.
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &self,
        engine: &PairwiseEngine,
        members: &[String],
        to: &[&Value],
        conv: [u8; 16],
        subject: &str,
        body: &str,
        now_ms: i64,
        rule: &PoolRule,
        record_own: bool,
    ) -> SendResult {
        let prepared = self.prepare(
            engine, members, to, conv, subject, body, now_ms, rule, record_own, None,
        );
        let (outbox_id, msg_id) = self.db.commit_outbound(&prepared.commit).unwrap();
        SendResult {
            record: prepared.commit.record,
            shard_path: prepared.commit.shard_path,
            epoch: prepared.epoch,
            msg_id,
            outbox_id,
        }
    }

    /// Take one record of the pool of `rule` in.
    pub fn receive(
        &self,
        engine: &PairwiseEngine,
        rule: &PoolRule,
        record: &Value,
        now_ms: i64,
        resolve: impl Fn(&str) -> Vec<Value>,
        peer_active: impl Fn(&str, &str) -> Option<bool>,
    ) -> Vec<ProcessOutcome> {
        let ctx = ProcessContext {
            channel: &rule.channel,
            now_ms,
            resolve_bundle: resolve,
            peer_active,
        };
        epix_envelope::process_record(
            &self.db,
            &self.identity_db,
            engine,
            &self.local(engine),
            record,
            &ctx,
        )
        .unwrap()
    }

    /// [`Device::receive`] for a record that reaches at most this device once.
    pub fn receive_one(
        &self,
        engine: &PairwiseEngine,
        rule: &PoolRule,
        record: &Value,
        now_ms: i64,
        resolve: impl Fn(&str) -> Vec<Value>,
    ) -> ProcessOutcome {
        self.receive(engine, rule, record, now_ms, resolve, |_, _| None)
            .into_iter()
            .next()
            .unwrap_or(ProcessOutcome::NoMatch)
    }
}
