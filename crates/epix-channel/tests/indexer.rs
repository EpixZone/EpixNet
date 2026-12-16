//! Nodes that exchange real pool records: the send path, the receive path,
//! the per-channel file and the identity file together, on the real engine.
//!
//! A node here is one device of one name. Records travel as the JSON a pool
//! holds; nothing else passes between nodes except the bundles in a shared
//! directory.

use epix_channel::{ChannelDb, IdentityDb};
use epix_content::pool::{self, PoolRule};
use epix_envelope::{
    process_record, record_id, Dest, Engine, FirstContactScan, HeldPrekey, IdentitySecret,
    LocalIdentity, OpenedFirst, OpenerLedger, ProcessContext, ProcessOutcome, SendRequest,
    SendResult, BODY_OVERHEAD, SLOTS,
};
use epix_pairwise_engine::PairwiseEngine;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[path = "indexer/controls.rs"]
mod controls;
#[path = "indexer/persistence.rs"]
mod persistence;

const MS_PER_DAY: i64 = 86_400_000;
/// A fixed clock: day 21,000, in week 3,000.
const NOW: i64 = 21_000 * MS_PER_DAY + 1;

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

fn channel_address() -> String {
    epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap()
}

/// The pool of a channel xite.
fn rule_for(channel: &str) -> PoolRule {
    PoolRule::parse(&json!({
        "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16, "pow_bits": 4,
        "pad_buckets": [20480, 40960, 131072], "max_record_bytes": 200000,
        "max_shard_bytes": 6000000
    }))
    .unwrap()
    .bound_to(channel)
    .unwrap()
}

/// The bundles every node can see, by name.
#[derive(Default)]
struct Directory {
    bundles: RefCell<HashMap<String, Vec<Value>>>,
}

impl Directory {
    fn publish(&self, xid: &str, bundle: &Value) {
        let mut bundles = self.bundles.borrow_mut();
        let list = bundles.entry(xid.to_string()).or_default();
        let ik = bundle["ik"].clone();
        list.retain(|b| b["ik"] != ik);
        list.push(bundle.clone());
    }

    fn of(&self, xid: &str) -> Vec<Value> {
        self.bundles.borrow().get(xid).cloned().unwrap_or_default()
    }
}

/// Counts how many slots were tried as a thread opener.
struct CountingScan {
    inner: Box<dyn FirstContactScan>,
    probes: Arc<AtomicUsize>,
}

impl FirstContactScan for CountingScan {
    fn open(
        &self,
        channel: &str,
        tag: &[u8; 32],
        slot: &[u8],
        generations: &[u32],
    ) -> Option<OpenedFirst> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.inner.open(channel, tag, slot, generations)
    }
}

/// One device of one name.
struct Node {
    engine: PairwiseEngine,
    db: ChannelDb,
    identity_db: IdentityDb,
    identity_id: i64,
    secret: IdentitySecret,
    xid: String,
    inst: [u8; 16],
    /// (generation, exp week)
    held: Vec<(HeldPrekey, i64)>,
    bundle: Value,
    probes: Arc<AtomicUsize>,
}

impl Node {
    fn new(xid: &str, directory: &Directory) -> Self {
        Self::with_seed(xid, rand32(), directory)
    }

    fn with_seed(xid: &str, seed: [u8; 32], directory: &Directory) -> Self {
        let engine = PairwiseEngine;
        let secret = IdentitySecret::new(seed);
        let db = ChannelDb::memory().unwrap();
        let identity_db = IdentityDb::memory().unwrap();
        let auth = format!("epix1{}", &hex::encode(rand32())[..38]);
        let identity_id = identity_db.upsert_identity(xid, &auth, 0, None).unwrap();
        db.upsert_identity(xid, &auth, 0, None).unwrap();
        let mut inst = [0u8; 16];
        inst.copy_from_slice(&rand32()[..16]);
        let mut node = Node {
            engine,
            db,
            identity_db,
            identity_id,
            secret,
            xid: xid.to_string(),
            inst,
            held: Vec::new(),
            bundle: Value::Null,
            probes: Arc::new(AtomicUsize::new(0)),
        };
        node.rotate(1, 3_016, directory);
        node
    }

    /// Make a generation and publish its bundle.
    fn rotate(&mut self, pk_idx: u32, exp_week: i64, directory: &Directory) {
        let secret = self.engine.new_prekey(&self.secret, &rand32(), pk_idx);
        let mut bundle =
            self.engine
                .build_bundle(&self.secret, &self.xid, &secret, pk_idx, exp_week, &self.inst);
        let key = epix_crypt::new_seed();
        bundle["auth"] = json!(epix_crypt::privatekey_to_address(&key).unwrap());
        let payload = self.engine.bundle_auth_payload(&bundle).unwrap();
        bundle["auth_sig"] = json!(epix_crypt::sign_keccak(&payload, &key).unwrap());
        assert!(self.engine.verify_bundle(&bundle));
        let info = self.engine.bundle_info(&bundle).unwrap();
        self.held.push((
            HeldPrekey {
                pk_idx,
                secret,
                bundle_hash: info.hash,
            },
            exp_week,
        ));
        directory.publish(&self.xid, &bundle);
        self.bundle = bundle;
    }

    fn local(&self) -> Vec<LocalIdentity> {
        let mut identity = LocalIdentity::new(
            &self.engine,
            self.identity_id,
            self.secret.clone(),
            &self.xid,
            &self.held,
        );
        identity.scan = Box::new(CountingScan {
            inner: identity.scan,
            probes: self.probes.clone(),
        });
        vec![identity]
    }

    fn probes(&self) -> usize {
        self.probes.load(Ordering::Relaxed)
    }

    /// Send one record to the given devices.
    fn send_to(
        &self,
        rule: &PoolRule,
        dests: &[&Value],
        conv: [u8; 16],
        subject: &str,
        body: &str,
        now_ms: i64,
    ) -> SendResult {
        let dests: Vec<Dest> = dests
            .iter()
            .map(|bundle| Dest::open(&self.engine, bundle).unwrap())
            .collect();
        let members = vec![self.xid.clone()];
        epix_envelope::send(
            &self.db,
            &self.engine,
            &SendRequest {
                identity_id: self.identity_id,
                id_secret: &self.secret,
                my_xid: &self.xid,
                my_inst: &self.inst,
                members: &members,
                dests: &dests,
                conv_id: conv,
                subject,
                body,
                now_ms,
                next_attempt_ms: now_ms,
                rule,
                record_own: true,
                mail_origin: None,
                rln_prover: None,
            },
        )
        .unwrap()
    }

    /// Take one record in from the pool of `rule`.
    fn receive(&self, rule: &PoolRule, record: &Value, directory: &Directory) -> Vec<ProcessOutcome> {
        self.receive_at(rule, record, directory, NOW)
    }

    fn receive_at(
        &self,
        rule: &PoolRule,
        record: &Value,
        directory: &Directory,
        now_ms: i64,
    ) -> Vec<ProcessOutcome> {
        self.try_receive_at(rule, record, directory, now_ms).unwrap()
    }

    fn try_receive_at(
        &self,
        rule: &PoolRule,
        record: &Value,
        directory: &Directory,
        now_ms: i64,
    ) -> epix_core::Result<Vec<ProcessOutcome>> {
        let epoch = record["epoch"].as_i64().unwrap();
        pool::verify_pool_record(record, rule, pool::week_of(epoch), now_ms)
            .expect("the record is admitted by its pool");
        let ctx = ProcessContext {
            channel: &rule.channel,
            now_ms,
            resolve_bundle: |xid: &str| directory.of(xid),
            peer_active: |_: &str, _: &str| Some(true),
        };
        process_record(
            &self.db,
            &self.identity_db,
            &self.engine,
            &self.local(),
            record,
            &ctx,
        )
    }

    /// Look at one record as a scan does before it takes the send lock.
    fn probe(&self, rule: &PoolRule, record: &Value) -> bool {
        epix_envelope::probe_record(&self.db, &self.local(), record, &rule.channel).unwrap()
    }

    /// Take a batch in as a scan does. `locks` counts how often the lock
    /// that sending waits on was taken.
    fn scan(
        &self,
        rule: &PoolRule,
        records: &[Value],
        directory: &Directory,
        locks: &Cell<usize>,
    ) -> Vec<ProcessOutcome> {
        self.scan_as(rule, records, directory, locks, Some(true))
    }

    /// [`Node::scan`] with what the chain says of every peer device:
    /// active, revoked, or not known.
    fn scan_as(
        &self,
        rule: &PoolRule,
        records: &[Value],
        directory: &Directory,
        locks: &Cell<usize>,
        active: Option<bool>,
    ) -> Vec<ProcessOutcome> {
        let ctx = ProcessContext {
            channel: &rule.channel,
            now_ms: NOW,
            resolve_bundle: |xid: &str| directory.of(xid),
            peer_active: |_: &str, _: &str| active,
        };
        epix_envelope::scan_batch(
            &self.db,
            &self.identity_db,
            &self.engine,
            &self.local(),
            records,
            &ctx,
            || locks.set(locks.get() + 1),
        )
        .unwrap()
    }

    fn bodies(&self, conv: [u8; 16]) -> Vec<String> {
        self.db
            .messages(self.identity_id, &hex::encode(conv))
            .unwrap()
            .iter()
            .map(|m| m["body"].as_str().unwrap().to_string())
            .collect()
    }

    fn sessions(&self, conv: [u8; 16], peer: &Node) -> Vec<i64> {
        let peer_ik = hex::encode(self.engine.identity_key(&peer.secret));
        self.db
            .sessions_for_leg(self.identity_id, &hex::encode(conv), &peer_ik)
            .unwrap()
    }

    /// The session this node would send on to `peer`, as (handshake time,
    /// initiator key).
    fn sending_on(&self, conv: [u8; 16], peer: &Node) -> Option<(i64, [u8; 32])> {
        let peer_ik = hex::encode(self.engine.identity_key(&peer.secret));
        let incarnation = self.engine.incarnation_tag(&peer.inst);
        let id = self
            .db
            .sending_session(self.identity_id, &hex::encode(conv), &peer_ik, &incarnation)
            .unwrap()?;
        let facts = self
            .engine
            .session_facts(&self.db.session_ratchet(id).unwrap())
            .unwrap();
        Some((facts.hs_ms, facts.initiator_ik))
    }
}

fn indexed(outcomes: &[ProcessOutcome]) -> Option<(&str, bool)> {
    outcomes.iter().find_map(|o| match o {
        ProcessOutcome::Indexed {
            subject,
            first_contact,
            ..
        } => Some((subject.as_str(), *first_contact)),
        _ => None,
    })
}

#[test]
fn a_thread_opens_and_continues_in_both_directions() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [9u8; 16];

    let first = alice.send_to(&rule, &[&bob.bundle], conv, "Hi", "meet at ZXQ1", NOW);
    // The record fills its pad bucket exactly and shows nothing of the body.
    let ct = base64_decode(first.record["ct"].as_str().unwrap());
    assert_eq!(ct.len(), 20_480);
    assert!(!ct.windows(4).any(|w| w == b"ZXQ1"));
    assert_eq!(first.record.as_object().unwrap().len(), 7);

    let outcomes = bob.receive(&rule, &first.record, &directory);
    assert_eq!(indexed(&outcomes), Some(("Hi", true)));
    assert_eq!(bob.bodies(conv), ["meet at ZXQ1"]);
    assert_eq!(bob.db.unread_count(bob.identity_id).unwrap(), 1);
    // The sender is the name the matching bundle was published under.
    match &outcomes[0] {
        ProcessOutcome::Indexed { sender_xid, .. } => {
            assert_eq!(sender_xid.as_deref(), Some("alice.epix"))
        }
        other => panic!("{other:?}"),
    }

    // Bob answers on the session Alice opened; Alice answers back.
    let reply = bob.send_to(&rule, &[&alice.bundle], conv, "re", "sounds good", NOW + 1);
    assert_eq!(indexed(&alice.receive(&rule, &reply.record, &directory)), Some(("re", false)));
    let third = alice.send_to(&rule, &[&bob.bundle], conv, "re2", "on my way", NOW + 2);
    assert_eq!(indexed(&bob.receive(&rule, &third.record, &directory)), Some(("re2", false)));
    // Each side holds the whole thread: what it received and its own copies.
    assert_eq!(bob.bodies(conv), ["meet at ZXQ1", "sounds good", "on my way"]);
    assert_eq!(alice.bodies(conv), ["meet at ZXQ1", "sounds good", "on my way"]);

    // One session on each side, and no second thread opener was ever sent.
    assert_eq!(alice.sessions(conv, &bob).len(), 1);
    assert_eq!(bob.sessions(conv, &alice).len(), 1);
    assert_eq!(alice.sending_on(conv, &bob), bob.sending_on(conv, &alice));

    // A record a node has already taken in changes nothing the second time.
    assert_eq!(bob.receive(&rule, &third.record, &directory), []);
    assert_eq!(bob.bodies(conv).len(), 3);
}

/// A record that is never published takes the threads it opened with it, and
/// no other. With the sessions of a real send: Alice's first record to Bob is
/// published, the second (more for Bob, and a thread opener for Carol) never
/// is. Failing the second leaves the thread with Bob, so the answer Bob
/// writes to the first record still opens at Alice.
#[test]
fn a_record_that_fails_takes_only_the_threads_it_opened() {
    let directory = Directory::default();
    let alice = Node::new("alice.epix", &directory);
    let (bob, carol) = (Node::new("bob.epix", &directory), Node::new("carol.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [11u8; 16];

    let first = alice.send_to(&rule, &[&bob.bundle], conv, "one", "published", NOW);
    alice.db.ack_outbound(first.outbox_id).unwrap();
    alice.send_to(&rule, &[&bob.bundle, &carol.bundle], conv, "two", "never published", NOW + 5_000);
    assert_eq!(alice.sessions(conv, &bob).len(), 1);
    assert_eq!(alice.sessions(conv, &carol).len(), 1);

    // A week in which every bundle the second record opened with has expired.
    let later = pool::week_of(pool::epoch_now(NOW)) + 1_000;
    let done = alice.db.fail_unpublishable(later, None).unwrap();
    assert_eq!((done.rows, done.sessions), (1, 1), "{done:?}");
    assert_eq!(alice.sessions(conv, &bob).len(), 1);
    assert!(alice.sessions(conv, &carol).is_empty());

    assert_eq!(indexed(&bob.receive(&rule, &first.record, &directory)), Some(("one", true)));
    let answer = bob.send_to(&rule, &[&alice.bundle], conv, "re", "got the first", NOW + 9_000);
    assert_eq!(indexed(&alice.receive(&rule, &answer.record, &directory)), Some(("re", false)));
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

/// Re-wrap the sealed `ct` of a record in a new record of the same pool: a new
/// throwaway author, a new proof of work, a new signature.
fn rewrap(record: &Value, rule: &PoolRule) -> Value {
    let key = epix_crypt::new_seed();
    let mut copy = json!({
        "v": 1,
        "epoch": record["epoch"],
        "tag": record["tag"],
        "ct": record["ct"],
        "pow": 0,
        "author": epix_crypt::privatekey_to_address(&key).unwrap(),
    });
    pool::solve_pow(&mut copy, rule, rule.pow_bits);
    copy["sign"] = json!(epix_crypt::sign(&pool::signed_data(&copy, rule), &key).unwrap());
    copy
}

#[test]
fn a_replayed_opener_is_accepted_once() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [1u8; 16];
    let first = alice.send_to(&rule, &[&bob.bundle], conv, "Hi", "once", NOW);
    assert_eq!(indexed(&bob.receive(&rule, &first.record, &directory)), Some(("Hi", true)));

    // The same sealed bytes in a new record: a different record id, so the
    // record itself is new to Bob, but the opener inside is not.
    let replay = rewrap(&first.record, &rule);
    assert_ne!(replay["sign"], first.record["sign"]);
    assert_eq!(
        bob.receive(&rule, &replay, &directory),
        [ProcessOutcome::AlreadyProcessed]
    );
    assert_eq!(bob.bodies(conv), ["once"]);
    assert_eq!(bob.sessions(conv, &alice).len(), 1);
    // And it is settled: a third look does not probe it again.
    let before = bob.probes();
    assert_eq!(bob.receive(&rule, &replay, &directory), []);
    assert_eq!(bob.probes(), before);
}

#[test]
fn an_opener_is_single_use_even_when_the_channel_file_is_lost() {
    let directory = Directory::default();
    let (alice, mut bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [2u8; 16];
    let first = alice.send_to(&rule, &[&bob.bundle], conv, "Hi", "once", NOW);
    assert_eq!(indexed(&bob.receive(&rule, &first.record, &directory)), Some(("Hi", true)));

    // Bob's channel file is gone, with its sessions, its messages and its
    // marks. The consumed-opener set is in the identity file and stays.
    bob.db = ChannelDb::memory().unwrap();
    let auth = bob
        .identity_db
        .identity_by_id(bob.identity_id)
        .unwrap()
        .unwrap()
        .auth_address;
    bob.db.upsert_identity("bob.epix", &auth, 0, None).unwrap();
    assert_eq!(
        bob.receive(&rule, &first.record, &directory),
        [ProcessOutcome::AlreadyProcessed]
    );
    assert!(bob.sessions(conv, &alice).is_empty(), "no session is derived a second time");
    assert!(bob.bodies(conv).is_empty());
}

#[test]
fn both_sides_opening_at_once_lose_nothing_and_agree_on_one_session() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [3u8; 16];

    // Each writes before it has seen the other's record.
    let from_alice = alice.send_to(&rule, &[&bob.bundle], conv, "a1", "from alice", NOW);
    let from_bob = bob.send_to(&rule, &[&alice.bundle], conv, "b1", "from bob", NOW + 5);
    assert_eq!(indexed(&bob.receive(&rule, &from_alice.record, &directory)), Some(("a1", true)));
    assert_eq!(indexed(&alice.receive(&rule, &from_bob.record, &directory)), Some(("b1", true)));

    // Each message arrived once, and each side holds both sessions.
    assert_eq!(bob.bodies(conv), ["from alice", "from bob"]);
    assert_eq!(alice.bodies(conv), ["from alice", "from bob"]);
    assert_eq!(alice.sessions(conv, &bob).len(), 2);
    assert_eq!(bob.sessions(conv, &alice).len(), 2);

    // Both now send on the session the other one opened (the one each is
    // certain the other holds). The next exchange settles the ranking: the
    // session with the later handshake wins on both sides.
    let a2 = alice.send_to(&rule, &[&bob.bundle], conv, "a2", "second from alice", NOW + 10);
    let b2 = bob.send_to(&rule, &[&alice.bundle], conv, "b2", "second from bob", NOW + 11);
    assert_eq!(indexed(&bob.receive(&rule, &a2.record, &directory)), Some(("a2", false)));
    assert_eq!(indexed(&alice.receive(&rule, &b2.record, &directory)), Some(("b2", false)));
    let a3 = alice.send_to(&rule, &[&bob.bundle], conv, "a3", "third from alice", NOW + 20);
    let b3 = bob.send_to(&rule, &[&alice.bundle], conv, "b3", "third from bob", NOW + 21);
    assert_eq!(indexed(&bob.receive(&rule, &a3.record, &directory)), Some(("a3", false)));
    assert_eq!(indexed(&alice.receive(&rule, &b3.record, &directory)), Some(("b3", false)));

    let (on_alice, on_bob) = (alice.sending_on(conv, &bob), bob.sending_on(conv, &alice));
    assert_eq!(on_alice, on_bob, "both sides send on the same session");
    assert_eq!(on_alice.unwrap().0, NOW + 5, "the session with the later handshake");
    assert_eq!(alice.bodies(conv).len(), 6);
    assert_eq!(bob.bodies(conv).len(), 6);
    // No further thread opener was sent after the first two.
    assert_eq!(alice.sessions(conv, &bob).len(), 2);
    assert_eq!(bob.sessions(conv, &alice).len(), 2);
}

#[test]
fn a_record_for_someone_else_is_probed_once() {
    let directory = Directory::default();
    let (alice, bob, carol) = (
        Node::new("alice.epix", &directory),
        Node::new("bob.epix", &directory),
        Node::new("carol.epix", &directory),
    );
    let rule = rule_for(&channel_address());
    let record = alice
        .send_to(&rule, &[&bob.bundle], [4u8; 16], "Hi", "for bob", NOW)
        .record;

    assert_eq!(carol.receive(&rule, &record, &directory), []);
    assert_eq!(carol.probes(), SLOTS, "every slot was tried once");
    let id = record_id(record["sign"].as_str().unwrap());
    assert!(carol.db.no_first_contact(&id, carol.identity_id).unwrap());
    assert!(!carol.db.is_processed(&id, carol.identity_id).unwrap());

    // The mark is final: no further probe, also after a new generation.
    assert_eq!(carol.receive(&rule, &record, &directory), []);
    assert_eq!(carol.probes(), SLOTS);

    // Bob, whom it is for, stops at the slot that opens.
    assert_eq!(indexed(&bob.receive(&rule, &record, &directory)), Some(("Hi", true)));
    assert!(bob.probes() <= SLOTS);
    assert!(!bob.db.no_first_contact(&id, bob.identity_id).unwrap());
}

#[test]
fn a_probe_rules_a_record_out_or_leaves_it_to_the_pass_that_stores() {
    let directory = Directory::default();
    let (alice, bob, carol) = (
        Node::new("alice.epix", &directory),
        Node::new("bob.epix", &directory),
        Node::new("carol.epix", &directory),
    );
    let rule = rule_for(&channel_address());
    let conv = [4u8; 16];
    let record = alice
        .send_to(&rule, &[&bob.bundle], conv, "Hi", "for bob", NOW)
        .record;
    let id = record_id(record["sign"].as_str().unwrap());

    // Not Carol's: ruled out for good, with the mark the receive path writes.
    assert!(!carol.probe(&rule, &record));
    assert_eq!(carol.probes(), SLOTS, "every slot was tried once");
    assert!(carol.db.no_first_contact(&id, carol.identity_id).unwrap());
    assert!(!carol.probe(&rule, &record));
    assert_eq!(carol.probes(), SLOTS, "a marked record is not tried again");
    assert_eq!(carol.receive(&rule, &record, &directory), []);
    assert_eq!(carol.probes(), SLOTS);

    // Bob's: the probe says so, and stores nothing.
    assert!(bob.probe(&rule, &record));
    assert!(!bob.db.no_first_contact(&id, bob.identity_id).unwrap());
    assert!(!bob.db.is_processed(&id, bob.identity_id).unwrap());
    assert!(bob.sessions(conv, &alice).is_empty());
    assert!(bob.bodies(conv).is_empty());
    assert!(bob.probe(&rule, &record), "it stays his until it is stored");

    assert_eq!(indexed(&bob.receive(&rule, &record, &directory)), Some(("Hi", true)));
    assert!(!bob.probe(&rule, &record), "a stored record needs no second pass");
}

#[test]
fn a_probe_finds_a_record_of_a_held_session_by_its_tag_alone() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [5u8; 16];
    let first = alice.send_to(&rule, &[&bob.bundle], conv, "Hi", "one", NOW);
    assert_eq!(indexed(&bob.receive(&rule, &first.record, &directory)), Some(("Hi", true)));
    let reply = bob.send_to(&rule, &[&alice.bundle], conv, "re", "two", NOW + 1);

    // Alice holds the session the reply travels on. The tag says so; no slot
    // is tried as a thread opener, and the session does not move.
    let tried = alice.probes();
    let session = alice.sessions(conv, &bob)[0];
    let ratchet = alice.db.session_ratchet(session).unwrap();
    assert!(alice.probe(&rule, &reply.record));
    assert_eq!(alice.probes(), tried);
    assert_eq!(alice.db.session_ratchet(session).unwrap(), ratchet);
    assert!(alice.bodies(conv).iter().all(|body| body != "two"));

    assert_eq!(indexed(&alice.receive(&rule, &reply.record, &directory)), Some(("re", false)));
    assert!(!alice.probe(&rule, &reply.record));
}

#[test]
fn a_scan_takes_the_lock_only_to_store_and_reads_a_batch_in_any_order() {
    let directory = Directory::default();
    let (alice, bob, carol) = (
        Node::new("alice.epix", &directory),
        Node::new("bob.epix", &directory),
        Node::new("carol.epix", &directory),
    );
    let rule = rule_for(&channel_address());
    let conv = [6u8; 16];
    let first = alice.send_to(&rule, &[&bob.bundle], conv, "Hi", "one", NOW).record;
    let second = alice.send_to(&rule, &[&bob.bundle], conv, "re", "two", NOW + 1).record;
    // Newest first, as a pool syncs: the second record travels on the
    // session that the first one opens.
    let batch = [second, first];

    // Nothing is Carol's. Every record is ruled out without the lock.
    let locks = Cell::new(0);
    assert_eq!(carol.scan(&rule, &batch, &directory, &locks), []);
    assert_eq!(locks.get(), 0);
    assert_eq!(carol.probes(), 2 * SLOTS);
    for record in &batch {
        let id = record_id(record["sign"].as_str().unwrap());
        assert!(carol.db.no_first_contact(&id, carol.identity_id).unwrap());
    }
    assert_eq!(carol.scan(&rule, &batch, &directory, &locks), []);
    assert_eq!(carol.probes(), 2 * SLOTS, "marked records are not tried again");

    // Bob gets both: the opener in the first round, and in the second round
    // the record that the new session makes readable.
    let outcomes = bob.scan(&rule, &batch, &directory, &locks);
    let subjects: Vec<_> = outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            ProcessOutcome::Indexed {
                subject,
                first_contact,
                ..
            } => Some((subject.as_str(), *first_contact)),
            _ => None,
        })
        .collect();
    assert_eq!(subjects, [("Hi", true), ("re", false)]);
    assert_eq!(bob.bodies(conv), ["one", "two"]);
    assert_eq!(locks.get(), 2, "one round for each record, and none after");

    // A batch that is already stored takes no lock.
    assert_eq!(bob.scan(&rule, &batch, &directory, &locks), []);
    assert_eq!(locks.get(), 2);
}

#[test]
fn a_record_from_a_revoked_device_is_dropped_once() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [8u8; 16];
    let first = alice.send_to(&rule, &[&bob.bundle], conv, "Hi", "one", NOW).record;
    assert_eq!(indexed(&bob.receive(&rule, &first, &directory)), Some(("Hi", true)));
    let second = alice.send_to(&rule, &[&bob.bundle], conv, "re", "two", NOW + 1).record;
    let id = record_id(second["sign"].as_str().unwrap());

    // Alice's device is revoked before her second record is scanned, and the
    // revocation is on record. Its tag names her session, so it is dropped
    // for good and nothing is opened.
    let alice_ik = hex::encode(bob.engine.identity_key(&alice.secret));
    bob.db
        .remember_revoked_device("alice.epix", None, &alice_ik, NOW)
        .unwrap();
    let locks = Cell::new(0);
    let batch = [second];
    assert_eq!(bob.scan_as(&rule, &batch, &directory, &locks, Some(false)), []);
    assert_eq!(locks.get(), 1);
    assert!(bob.db.is_processed(&id, bob.identity_id).unwrap());
    assert_eq!(bob.bodies(conv), ["one"]);

    // It is settled: a later pass does not take the lock for it again.
    assert_eq!(bob.scan_as(&rule, &batch, &directory, &locks, Some(false)), []);
    assert_eq!(locks.get(), 1);
}

/// A device can be blocked for one look at the chain with no revocation on
/// record: the snapshot was incomplete, or the device was linked a moment
/// ago. Its record is neither opened nor dropped. It waits, the session does
/// not move, and the record opens once the block is gone.
#[test]
fn a_record_from_a_device_blocked_for_now_waits() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [8u8; 16];
    let first = alice.send_to(&rule, &[&bob.bundle], conv, "Hi", "one", NOW).record;
    assert_eq!(indexed(&bob.receive(&rule, &first, &directory)), Some(("Hi", true)));
    let second = alice.send_to(&rule, &[&bob.bundle], conv, "re", "two", NOW + 1).record;
    let id = record_id(second["sign"].as_str().unwrap());

    let locks = Cell::new(0);
    let batch = [second];
    for _ in 0..2 {
        assert_eq!(
            bob.scan_as(&rule, &batch, &directory, &locks, Some(false)),
            [ProcessOutcome::DeferredBlockedPeer]
        );
        assert!(!bob.db.is_processed(&id, bob.identity_id).unwrap());
        assert!(!bob.db.no_first_contact(&id, bob.identity_id).unwrap());
        assert_eq!(bob.bodies(conv), ["one"]);
    }

    // The next look at the chain shows the device as active.
    let outcomes = bob.scan_as(&rule, &batch, &directory, &locks, Some(true));
    assert_eq!(indexed(&outcomes), Some(("re", false)));
    assert_eq!(bob.bodies(conv), ["one", "two"]);
}

/// A scan rules out nearly every record of a shard. Their marks are written
/// together, so that a shard costs one write to disk and not one per record.
#[test]
fn the_marks_of_a_batch_are_written_together() {
    let directory = Directory::default();
    let carol = Node::new("carol.epix", &directory);
    let id = carol.identity_id;
    carol.db.mark_no_first_contact_many(&[]).unwrap();
    carol
        .db
        .mark_no_first_contact_many(&[([1u8; 16], id), ([2u8; 16], id), ([1u8; 16], id)])
        .unwrap();
    assert!(carol.db.no_first_contact(&[1u8; 16], id).unwrap());
    assert!(carol.db.no_first_contact(&[2u8; 16], id).unwrap());
    assert!(!carol.db.no_first_contact(&[3u8; 16], id).unwrap());
    assert!(!carol.db.no_first_contact(&[1u8; 16], id + 1).unwrap());
}

#[test]
fn only_generations_that_cover_the_records_week_are_tried() {
    let directory = Directory::default();
    let (alice, mut bob, carol) = (
        Node::new("alice.epix", &directory),
        Node::new("bob.epix", &directory),
        Node::new("carol.epix", &directory),
    );
    let rule = rule_for(&channel_address());
    // Week 3,000. Carol holds one generation that expired in week 2,990 and
    // one that expires in 3,020, more than 17 weeks ahead: neither covers it.
    let mut carol = carol;
    carol.held.clear();
    carol.rotate(1, 2_990, &directory);
    carol.rotate(2, 3_020, &directory);
    let record = alice
        .send_to(&rule, &[&bob.bundle], [5u8; 16], "Hi", "for bob", NOW)
        .record;
    assert_eq!(carol.receive(&rule, &record, &directory), []);
    assert_eq!(carol.probes(), 0, "no key Carol holds could open an opener of this week");
    let id = record_id(record["sign"].as_str().unwrap());
    assert!(carol.db.no_first_contact(&id, carol.identity_id).unwrap());

    // Bob holds the generation the opener was sealed to and a newer one. The
    // opener opens with the right one, whichever is tried first.
    bob.rotate(2, 3_017, &directory);
    assert_eq!(indexed(&bob.receive(&rule, &record, &directory)), Some(("Hi", true)));
}

#[test]
fn an_opener_waits_for_its_senders_bundle() {
    let directory = Directory::default();
    let (mut alice, mut bob) = (
        Node::new("alice.epix", &directory),
        Node::new("bob.epix", &directory),
    );
    let rule = rule_for(&channel_address());
    let conv = [6u8; 16];
    let record = alice
        .send_to(&rule, &[&bob.bundle], conv, "Hi", "who am I", NOW)
        .record;

    // Bob has not synced Alice's bundle yet: he cannot tell her message from
    // one that only claims her name.
    directory.bundles.borrow_mut().remove("alice.epix").unwrap();
    assert_eq!(bob.receive(&rule, &record, &directory), []);
    let id = record_id(record["sign"].as_str().unwrap());
    assert!(bob.db.is_processed(&id, bob.identity_id).unwrap());
    assert!(bob.db.has_pending_openers().unwrap());
    assert!(bob.bodies(conv).is_empty());
    assert!(bob.sessions(conv, &alice).is_empty());

    let probes = bob.probes();
    assert!(!bob.probe(&rule, &record));
    assert_eq!(bob.probes(), probes);
    drop(record);
    bob.held.clear();
    let retry = || {
        let (outcomes, errors) = epix_envelope::retry_pending_openers(
            &bob.db,
            &bob.engine,
            &bob.local(),
            &ProcessContext {
                channel: &rule.channel,
                now_ms: NOW + 1,
                resolve_bundle: |xid: &str| directory.of(xid),
                peer_active: |_: &str, _: &str| Some(true),
            },
        )
        .unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        outcomes
    };

    // Someone else's bundle under Alice's name does not help.
    let mallory = Node::new("mallory.epix", &directory);
    directory
        .bundles
        .borrow_mut()
        .insert("alice.epix".into(), vec![mallory.bundle.clone()]);
    assert_eq!(retry(), []);
    assert!(bob.bodies(conv).is_empty());

    // Alice restored her device before the bundle arrived. The new bundle
    // proves her identity, but cannot change the opener's peer incarnation.
    alice.inst = [0x46; 16];
    alice.rotate(2, 3_020, &directory);
    assert_eq!(indexed(&retry()), Some(("Hi", true)));
    assert!(retry().is_empty());
    assert!(!bob.db.has_pending_openers().unwrap());
    assert_eq!(bob.sessions(conv, &alice).len(), 1);
    assert!(bob.sending_on(conv, &alice).is_none());
    assert_eq!(bob.bodies(conv), ["who am I"]);
}

#[test]
fn a_directory_block_preserves_pending_mail_but_a_final_revocation_still_prevents_delivery() {
    let directory = Directory::default();
    let alice = Node::new("alice.epix", &directory);
    let carol = Node::new("carol.epix", &directory);
    let mut bob = Node::new("bob.epix", &directory);
    let rule = rule_for(&channel_address());
    let a = [0x24; 16];
    let c = [0x25; 16];
    let records = [
        alice
            .send_to(&rule, &[&bob.bundle], a, "hello", "from Alice", NOW)
            .record,
        carol
            .send_to(&rule, &[&bob.bundle], c, "hello", "from Carol", NOW)
            .record,
    ];

    // A legacy snapshot temporarily blocks both devices, even though both
    // bundles are locally present. Both openers survive loss of the pool.
    assert!(bob
        .scan_as(&rule, &records, &directory, &Cell::new(0), Some(false))
        .is_empty());
    assert!(bob.db.has_pending_openers().unwrap());
    drop(records);
    bob.held.clear();
    let retry = |active| {
        epix_envelope::retry_pending_openers(
            &bob.db,
            &bob.engine,
            &bob.local(),
            &ProcessContext {
                channel: &rule.channel,
                now_ms: NOW + 1,
                resolve_bundle: |xid: &str| directory.of(xid),
                peer_active: |_: &str, _: &str| Some(active),
            },
        )
        .unwrap()
    };
    assert_eq!(retry(false), (vec![], vec![]));
    assert!(bob.db.has_pending_openers().unwrap());
    assert!(bob.bodies(a).is_empty());
    assert!(bob.sessions(a, &alice).is_empty());

    // A finalized tombstone for Carol remains authoritative even if the next
    // snapshot reports both devices as active and offers both real bundles.
    bob.db
        .remember_revoked_device(
            &carol.xid,
            carol.bundle["auth"].as_str(),
            &hex::encode(carol.engine.identity_key(&carol.secret)),
            NOW,
        )
        .unwrap();
    let (outcomes, errors) = retry(true);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("is revoked"));
    assert_eq!(bob.bodies(a), ["from Alice"]);
    assert_eq!(bob.sessions(a, &alice).len(), 1);
    assert!(bob.bodies(c).is_empty());
    assert!(bob.sessions(c, &carol).is_empty());
}

#[test]
fn an_unreadable_pending_row_does_not_hold_up_a_verified_sender() {
    let directory = Directory::default();
    let alice = Node::new("alice.epix", &directory);
    let bob = Node::new("bob.epix", &directory);
    let rule = rule_for(&channel_address());
    let conv = [0x23; 16];
    let record = alice
        .send_to(&rule, &[&bob.bundle], conv, "later", "arrived", NOW)
        .record;
    directory.bundles.borrow_mut().remove("alice.epix");
    assert!(bob.receive(&rule, &record, &directory).is_empty());
    bob.db
        .database()
        .conn()
        .unwrap()
        .execute(
            "INSERT INTO pending_opener(tag,identity_id,record_id,opened_ms,material,enc)
         VALUES (zeroblob(32),1,zeroblob(16),?1,x'ff',0)",
            [NOW - 1],
        )
        .unwrap();
    directory.publish(&alice.xid, &alice.bundle);
    let (outcomes, errors) = epix_envelope::retry_pending_openers(
        &bob.db,
        &bob.engine,
        &bob.local(),
        &ProcessContext {
            channel: &rule.channel,
            now_ms: NOW,
            resolve_bundle: |xid: &str| directory.of(xid),
            peer_active: |_: &str, _: &str| Some(true),
        },
    )
    .unwrap();
    assert_eq!(indexed(&outcomes), Some(("later", true)));
    assert_eq!(errors.len(), 1);
    assert_eq!(bob.bodies(conv), ["arrived"]);
}

#[test]
fn a_name_in_the_body_is_not_believed_without_its_key() {
    let directory = Directory::default();
    let (alice, bob, mallory) = (
        Node::new("alice.epix", &directory),
        Node::new("bob.epix", &directory),
        Node::new("mallory.epix", &directory),
    );
    let rule = rule_for(&channel_address());
    let conv = [7u8; 16];
    // Mallory writes Alice's name into the body of her own record.
    let mut forger = mallory;
    forger.xid = "alice.epix".into();
    let record = forger
        .send_to(&rule, &[&bob.bundle], conv, "urgent", "send money", NOW)
        .record;
    assert_eq!(bob.receive(&rule, &record, &directory), []);
    assert!(bob.bodies(conv).is_empty());
    let _ = alice;
}

#[test]
fn a_claim_another_pass_holds_leaves_the_record_for_later() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [8u8; 16];
    let record = alice
        .send_to(&rule, &[&bob.bundle], conv, "Hi", "later", NOW)
        .record;
    let id = record_id(record["sign"].as_str().unwrap());

    // Find the opener's tag and claim it, as a pass that crashed between its
    // first and second step would have left it.
    let ct = base64_decode(record["ct"].as_str().unwrap());
    let scan = bob.engine.first_contact_scan(
        &bob.secret,
        &bob.held.iter().map(|(h, _)| h.clone()).collect::<Vec<_>>(),
    );
    let tag: [u8; 32] = (0..SLOTS)
        .map(|j| <[u8; 32]>::try_from(&ct[j * 32..(j + 1) * 32]).unwrap())
        .enumerate()
        .find(|(j, tag)| {
            let at = SLOTS * 32 + j * epix_envelope::SLOT_LEN;
            scan.open(&rule.channel, tag, &ct[at..at + epix_envelope::SLOT_LEN], &[1])
                .is_some()
        })
        .map(|(_, tag)| tag)
        .unwrap();
    bob.identity_db
        .claim(&tag, bob.identity_id, 1, &rule.channel, &id)
        .unwrap();

    assert_eq!(bob.receive(&rule, &record, &directory), []);
    assert!(bob.bodies(conv).is_empty());
    assert!(!bob.db.no_first_contact(&id, bob.identity_id).unwrap(), "no mark while claimed");
    assert!(!bob.db.is_processed(&id, bob.identity_id).unwrap());

    // The check finds no processed mark for the claimed record, so the claim
    // is released and the opener is accepted on the next pass.
    bob.identity_db.release(&tag).unwrap();
    assert_eq!(indexed(&bob.receive(&rule, &record, &directory)), Some(("Hi", true)));
    assert_eq!(bob.bodies(conv), ["later"]);
}

#[test]
fn a_record_opens_only_in_the_channel_it_was_sealed_for() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let (mail, clone) = (rule_for(&channel_address()), rule_for(&channel_address()));
    let conv = [10u8; 16];
    let record = alice
        .send_to(&mail, &[&bob.bundle], conv, "Hi", "in mail", NOW)
        .record;

    // The record is not admitted by another pool.
    let week = pool::week_of(record["epoch"].as_i64().unwrap());
    assert!(pool::verify_pool_record(&record, &clone, week, NOW).is_err());
    // And its sealed bytes, re-wrapped as a valid record of the other pool,
    // open for nobody there.
    let lifted = rewrap(&record, &clone);
    assert!(pool::verify_pool_record(&lifted, &clone, week, NOW).is_ok());
    assert_eq!(bob.receive(&clone, &lifted, &directory), []);
    assert!(bob.bodies(conv).is_empty());
    // In its own channel it opens.
    assert_eq!(indexed(&bob.receive(&mail, &record, &directory)), Some(("Hi", true)));
}

#[test]
fn one_record_reaches_several_devices_and_names() {
    let directory = Directory::default();
    let alice = Node::new("alice.epix", &directory);
    let (bob_laptop, bob_phone) = (Node::new("bob.epix", &directory), Node::new("bob.epix", &directory));
    let carol = Node::new("carol.epix", &directory);
    let rule = rule_for(&channel_address());
    let conv = [11u8; 16];
    let record = alice
        .send_to(
            &rule,
            &[&bob_laptop.bundle, &bob_phone.bundle, &carol.bundle],
            conv,
            "all",
            "to three devices",
            NOW,
        )
        .record;
    for node in [&bob_laptop, &bob_phone, &carol] {
        assert_eq!(indexed(&node.receive(&rule, &record, &directory)), Some(("all", true)));
        assert_eq!(node.bodies(conv), ["to three devices"]);
    }
    // Alice holds one session per device, not per name.
    assert_eq!(alice.sessions(conv, &bob_laptop).len(), 1);
    assert_eq!(alice.sessions(conv, &bob_phone).len(), 1);
    // Each device answers on its own session.
    let reply = bob_phone.send_to(&rule, &[&alice.bundle], conv, "re", "from the phone", NOW + 1);
    assert_eq!(indexed(&alice.receive(&rule, &reply.record, &directory)), Some(("re", false)));

    // More devices than a record has slots is refused, not cut short.
    let many: Vec<Node> = (0..SLOTS + 1).map(|i| Node::new(&format!("n{i}.epix"), &directory)).collect();
    let dests: Vec<Dest> = many
        .iter()
        .map(|n| Dest::open(&alice.engine, &n.bundle).unwrap())
        .collect();
    let members = vec!["alice.epix".to_string()];
    let request = SendRequest {
        identity_id: alice.identity_id,
        id_secret: &alice.secret,
        my_xid: "alice.epix",
        my_inst: &alice.inst,
        members: &members,
        dests: &dests,
        conv_id: conv,
        subject: "s",
        body: "b",
        now_ms: NOW,
        next_attempt_ms: NOW,
        rule: &rule,
        record_own: false,
        mail_origin: None,
        rln_prover: None,
    };
    assert!(epix_envelope::prepare_send(&alice.db, &alice.engine, &request).is_err());
}

#[test]
fn a_send_refuses_what_it_cannot_do_whole() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let members = vec!["alice.epix".to_string()];
    let request = |dests: &[Dest], body: &str, rule: &PoolRule| {
        epix_envelope::prepare_send(
            &alice.db,
            &alice.engine,
            &SendRequest {
                identity_id: alice.identity_id,
                id_secret: &alice.secret,
                my_xid: "alice.epix",
                my_inst: &alice.inst,
                members: &members,
                dests,
                conv_id: [12u8; 16],
                subject: "s",
                body,
                now_ms: NOW,
                next_attempt_ms: NOW,
                rule,
                record_own: false,
                mail_origin: None,
                rln_prover: None,
            },
        )
        .map(|prepared| prepared.commit.record)
    };
    let to_bob = |may_open| {
        vec![Dest {
            may_open,
            ..Dest::open(&alice.engine, &bob.bundle).unwrap()
        }]
    };

    // A body above the largest bucket.
    let too_long = "x".repeat(131_072 - BODY_OVERHEAD);
    assert!(request(&to_bob(true), &too_long, &rule).is_err());
    // No destinations.
    assert!(request(&[], "b", &rule).is_err());
    // A bundle that is not a bundle.
    let broken = vec![Dest {
        bundle: json!({"v": 5, "xid": "bob.epix"}),
        incarnation: [0u8; 8],
        may_open: true,
    }];
    assert!(request(&broken, "b", &rule).is_err());
    // A device with no session whose bundle may not open a thread.
    assert!(request(&to_bob(false), "b", &rule).is_err());
    // A pool of the old class, or one that does not know its address.
    let old = PoolRule {
        class: pool::POOL_RECORD_FORMAT.into(),
        ..rule.clone()
    };
    assert!(request(&to_bob(true), "b", &old).is_err());
    let unbound = PoolRule {
        channel: String::new(),
        ..rule.clone()
    };
    assert!(request(&to_bob(true), "b", &unbound).is_err());
    // Nothing above stored a session or a record.
    assert!(alice.sessions([12u8; 16], &bob).is_empty());
    assert!(alice.db.pending_outbound(usize::MAX).unwrap().is_empty());
    // And the same request, allowed, works.
    assert!(request(&to_bob(true), "b", &rule).is_ok());
}

#[test]
fn an_opener_dated_far_ahead_of_its_record_is_refused() {
    let directory = Directory::default();
    let (alice, bob) = (Node::new("alice.epix", &directory), Node::new("bob.epix", &directory));
    let rule = rule_for(&channel_address());
    let conv = [13u8; 16];
    // Alice's clock for the handshake is five days ahead of the day the
    // record is stamped with. The record's day is today's, so the pool
    // admits it; the handshake time is what is refused.
    let dests = vec![Dest::open(&alice.engine, &bob.bundle).unwrap()];
    let members = vec!["alice.epix".to_string()];
    let ahead = NOW + 5 * MS_PER_DAY;
    let mut prepared = epix_envelope::prepare_send(
        &alice.db,
        &alice.engine,
        &SendRequest {
            identity_id: alice.identity_id,
            id_secret: &alice.secret,
            my_xid: "alice.epix",
            my_inst: &alice.inst,
            members: &members,
            dests: &dests,
            conv_id: conv,
            subject: "s",
            body: "from the future",
            now_ms: ahead,
            next_attempt_ms: ahead,
            rule: &rule,
            record_own: false,
            mail_origin: None,
            rln_prover: None,
        },
    )
    .unwrap();
    // Re-stamp the record with today's day, as a sender with a wrong
    // handshake clock but a right calendar would produce it.
    let key = epix_crypt::new_seed();
    let record = prepared.commit.record.as_object_mut().unwrap();
    record.insert("epoch".into(), json!(pool::epoch_now(NOW)));
    record.insert("author".into(), json!(epix_crypt::privatekey_to_address(&key).unwrap()));
    record.remove("sign");
    let mut record = Value::Object(record.clone());
    pool::solve_pow(&mut record, &rule, rule.pow_bits);
    record["sign"] = json!(epix_crypt::sign(&pool::signed_data(&record, &rule), &key).unwrap());

    assert_eq!(bob.receive(&rule, &record, &directory), []);
    assert!(bob.bodies(conv).is_empty());
    assert!(bob.sessions(conv, &alice).is_empty());
}
