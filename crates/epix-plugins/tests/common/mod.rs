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

/// Write and sign a directory xite: user folders gated by the xID chain cert,
/// with the rules for bundle files, and no pool. Returns its root.
pub fn write_directory(key: &str, address: &str, storage: &epix_xite::XiteStorage) -> Value {
    let mut users = json!({
        "address": address,
        "inner_path": "data/users/content.json",
        "modified": 1.0,
        "files": {},
        "user_contents": {
            "permissions": {},
            "cert_signers": { "xid.epix": ["chain"] },
            "permission_rules": {
                ".*": { "files_allowed": "data\\.json|data-[0-9a-z]+\\.json", "max_size": 65536 }
            }
        }
    });
    epix_content::sign(&mut users, key).unwrap();
    storage
        .write("data/users/content.json", &serde_json::to_vec(&users).unwrap())
        .unwrap();
    let mut root = json!({
        "address": address,
        "modified": 1.0,
        "files": {},
        "includes": { "data/users/content.json": {} }
    });
    epix_content::sign(&mut root, key).unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    root
}

/// The directory as earlier releases knew it: the same xite, whose root also
/// declares the mail pool of the old record class, with one shard of it on
/// disk. Returns its root and the shard's path.
pub fn write_directory_with_old_pool(
    key: &str,
    address: &str,
    storage: &epix_xite::XiteStorage,
) -> (Value, String) {
    let mut root = write_directory(key, address, storage);
    let object = root.as_object_mut().unwrap();
    object.remove("signs");
    object.insert(
        "pool".into(),
        json!({ "channels": {
            "dir": "pool", "class": "epix-pool-1", "since_week": 0, "fanout": 16,
            "pow_bits": 6, "pad_buckets": [8192, 32768], "max_record_bytes": 60000,
            "max_shard_bytes": 6_000_000, "sync_order": "newest_first"
        }}),
    );
    object.insert("ignore".into(), json!("pool/.*"));
    epix_content::sign(&mut root, key).unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    let shard = "pool/w2956/0a.json".to_string();
    storage
        .write(&shard, br#"{"record_format":"epix-pool-1","env":[]}"#)
        .unwrap();
    (root, shard)
}

/// Write and sign a channel xite: the channel declaration with its pool rule,
/// and no user content. Returns its root.
pub fn write_channel_xite(key: &str, address: &str, storage: &epix_xite::XiteStorage) -> Value {
    let mut root = json!({
        "address": address,
        "modified": 1.0,
        "files": {},
        "channel": { "v": 1, "pool": "channels", "link": "?Thread/{conv_id}" },
        "pool": { "channels": channel_pool_rule(16) },
        "ignore": "pool/.*"
    });
    epix_content::sign(&mut root, key).unwrap();
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    root
}

/// Name this process's Epix Mail and directory. The node reads each variable
/// once, so call this once per test binary, before a runtime starts and
/// before anything asks which xites they are.
pub fn name_lab_xites(mail: &str, directory: &str) {
    // The lab identities only exist on this node. Without a validator
    // checkpoint, verified resolution stays offline and these tests exercise
    // local pins without asking a public RPC about synthetic names.
    epix_chain::set_verify_finality(true);
    assert!(!epix_chain::trust_usable());
    std::env::set_var(epix_plugins::channel::MAIL_XITE_ENV, mail);
    std::env::set_var(epix_plugins::channel::DIRECTORY_XITE_ENV, directory);
    assert_eq!(epix_plugins::channel::mail_xite(), mail);
    assert_eq!(epix_plugins::channel::directory_xite(), directory);
}

/// The paths of the pool shards a xite's folder holds.
pub fn pool_files(storage: &epix_xite::XiteStorage) -> Vec<String> {
    storage
        .list_files()
        .unwrap()
        .into_iter()
        .filter(|path| path.starts_with("pool/") && path.ends_with(".json"))
        .collect()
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
        engine.sign_bundle(&secret, &mut bundle, &key).unwrap();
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
