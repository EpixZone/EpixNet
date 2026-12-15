//! Real engine, temporary SQLite files, synthetic accounts and no network.
//! These tests close every handle and exercise transaction boundaries. They
//! do not simulate power loss, a torn disk write or restoring a device image.
use super::*;
use epix_channel::PrekeyRow;
use epix_envelope::{
    prepare_control, prepare_send, OutboundCommit, PrekeySecret, MAX_CONTROL_HOPS,
};
use rusqlite::Connection;
use std::path::{Path, PathBuf};

type StoredRow = Vec<rusqlite::types::Value>;
const CONV: [u8; 16] = [0x67; 16];
const BODY: &str = "private persistence fixture 7e136b4c";

/// Only the device seed and optional storage key come from outside SQLite.
struct Files {
    _home: tempfile::TempDir,
    mail: PathBuf,
    identity: PathBuf,
    key: Option<[u8; 32]>,
    channel: String,
    secret: IdentitySecret,
}

impl Files {
    fn new(xid: &str, directory: &Directory, rule: &PoolRule, encrypted: bool) -> Self {
        let fixture = Node::new(xid, directory);
        let home = tempfile::tempdir().unwrap();
        let files = Self {
            mail: home.path().join(format!("{}.db", rule.channel)),
            identity: home.path().join("identity.db"),
            _home: home,
            key: encrypted.then(rand32),
            channel: rule.channel.clone(),
            secret: fixture.secret,
        };
        let (db, identities) = files.databases();
        let auth = fixture.bundle["auth"].as_str().unwrap();
        let bundle = fixture.bundle.to_string();
        let id = identities
            .upsert_identity(xid, auth, 0, Some(&bundle))
            .unwrap();
        assert_eq!(db.upsert_identity(xid, auth, 0, Some(&bundle)).unwrap(), id);
        identities.set_inst(id, &fixture.inst).unwrap();
        for (held, exp_week) in fixture.held {
            identities
                .insert_prekey(
                    id,
                    &PrekeyRow {
                        pk_idx: held.pk_idx,
                        secret: held.secret.secret.clone(),
                        bundle_hash: Some(held.bundle_hash),
                        created_week: pool::week_of(pool::epoch_now(NOW)),
                        exp_week,
                        created_ms: NOW,
                    },
                )
                .unwrap();
        }
        files
    }

    fn databases(&self) -> (ChannelDb, IdentityDb) {
        let identities = match self.key {
            Some(key) => IdentityDb::open_encrypted(&self.identity, key),
            None => IdentityDb::open(&self.identity),
        }
        .unwrap();
        let (db, lost) =
            ChannelDb::open_tracked(&self.mail, self.key, &identities, &self.channel, NOW).unwrap();
        assert!(!lost);
        (db, identities)
    }

    fn open(&self) -> Node {
        let (db, identity_db) = self.databases();
        let row = identity_db.identities().unwrap().pop().unwrap();
        let identity_id = row.identity_id;
        let held = identity_db
            .prekeys(identity_id)
            .unwrap()
            .into_iter()
            .map(|row| {
                (
                    HeldPrekey {
                        pk_idx: row.pk_idx,
                        secret: PrekeySecret {
                            secret: row.secret.clone(),
                        },
                        bundle_hash: row.bundle_hash.unwrap(),
                    },
                    row.exp_week,
                )
            })
            .collect();
        Node {
            engine: PairwiseEngine,
            inst: identity_db.inst(identity_id).unwrap().unwrap(),
            db,
            identity_db,
            identity_id,
            secret: self.secret.clone(),
            xid: row.xid,
            held,
            bundle: serde_json::from_str(&row.bundle_json.unwrap()).unwrap(),
            probes: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn restart(&self, node: Node) -> Node {
        drop(node);
        self.open()
    }

    /// Compare the actual stored rows, including replacement tags, leases,
    /// dependencies and message counters. Do not print secrets on failure.
    fn snapshot(&self) -> Vec<Vec<StoredRow>> {
        let conn = Connection::open(&self.mail).unwrap();
        [
            "session",
            "expected_tag",
            "processed",
            "ratchet_control",
            "thread",
            "msg",
            "outbound",
            "outbound_dependency",
            "outbound_control",
        ]
        .iter()
        .map(|table| {
            let mut query = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
                .unwrap();
            let n = query.column_count();
            let rows = query
                .query_map([], |row| (0..n).map(|i| row.get(i)).collect())
                .unwrap();
            rows.collect::<rusqlite::Result<_>>().unwrap()
        })
        .collect()
    }

    fn check_storage(&self, node: &Node, commit: &OutboundCommit) {
        let encrypted = self.key.is_some();
        let conn = Connection::open(&self.mail).unwrap();
        let stored: (bool, Vec<u8>, bool, String, bool, String) = conn
            .query_row(
                "SELECT s.enc,s.ratchet,o.key_enc,o.author_key,m.enc,m.body
             FROM session s CROSS JOIN outbound o JOIN msg m ON m.msg_id=o.msg_id",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .unwrap();
        let (state_enc, ratchet, key_enc, author, mail_enc, body) = stored;
        assert_eq!(
            (state_enc, key_enc, mail_enc),
            (encrypted, encrypted, encrypted)
        );
        assert_eq!(ratchet != commit.sessions[0].ratchet_after, encrypted);
        assert_eq!(author != commit.recovery.author_private_key, encrypted);
        assert_eq!(!body.contains(BODY), encrypted);
        let identity = Connection::open(&self.identity).unwrap();
        let (enc, private): (bool, Vec<u8>) = identity
            .query_row("SELECT enc,secret FROM prekey", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(enc, encrypted);
        assert_eq!(private != node.held[0].0.secret.secret, encrypted);
    }
}

/// Inject an error at a named SQL write and require that exact fault. This
/// guards against a fixture passing by failing an earlier validation.
fn fail_write<T>(path: &Path, on: &str, action: impl FnOnce() -> epix_core::Result<T>) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_write {on} BEGIN SELECT RAISE(ABORT,'fixture write failure'); END;"
    ))
    .unwrap();
    let err = action().err().expect("write should fail");
    conn.execute_batch("DROP TRIGGER fail_write;").unwrap();
    assert!(err.to_string().contains("fixture write failure"), "{err}");
}

fn prepare(sender: &Node, peer: &Node, rule: &PoolRule, now: i64) -> OutboundCommit {
    prepare_send(
        &sender.db,
        &sender.engine,
        &SendRequest {
            identity_id: sender.identity_id,
            id_secret: &sender.secret,
            my_xid: &sender.xid,
            my_inst: &sender.inst,
            members: std::slice::from_ref(&sender.xid),
            dests: &[Dest::open(&sender.engine, &peer.bundle).unwrap()],
            conv_id: CONV,
            subject: "durable",
            body: BODY,
            now_ms: now,
            next_attempt_ms: now,
            rule,
            record_own: true,
            mail_origin: None,
            rln_prover: None,
        },
    )
    .unwrap()
    .commit
}

#[test]
fn mail_commit_is_all_or_nothing_and_retries_use_the_stored_record() {
    for encrypted in [false, true] {
        let directory = Directory::default();
        let rule = rule_for(&channel_address());
        let a = Files::new("alice.epix", &directory, &rule, encrypted);
        let b = Files::new("bob.epix", &directory, &rule, encrypted);
        let mut alice = a.open();
        let mut bob = b.open();
        let opener = alice.send_to(&rule, &[&bob.bundle], CONV, "Hi", "hello", NOW);
        assert_eq!(
            indexed(&bob.receive(&rule, &opener.record, &directory)),
            Some(("Hi", true))
        );
        alice.db.ack_outbound(opener.outbox_id).unwrap();

        let commit = prepare(&alice, &bob, &rule, NOW + 1);
        let session = &commit.sessions[0];
        let id = session.session_id.expect("established send");
        let before = a.snapshot();
        fail_write(&a.mail, "AFTER INSERT ON outbound_dependency", || {
            alice.db.commit_outbound(&commit)
        });
        alice = a.restart(alice);
        assert!(a.snapshot() == before, "the send left a partial commit");
        let (outbox, _) = alice.db.commit_outbound(&commit).unwrap();
        a.check_storage(&alice, &commit);
        let committed = a.snapshot();
        drop(alice);
        if encrypted {
            assert!(ChannelDb::open(&a.mail).is_err());
            assert!(ChannelDb::open_encrypted(&a.mail, rand32()).is_err());
            let wrong_key = IdentityDb::open_encrypted(&a.identity, rand32())
                .and_then(|identities| identities.prekeys(session.identity_id));
            assert!(wrong_key.is_err());
        }
        alice = a.open();
        assert!(alice.db.session_ratchet(id).unwrap() == session.ratchet_after);
        assert!(alice.db.commit_outbound(&commit).is_err(), "stale state");
        assert!(a.snapshot() == committed);
        let pending = alice.db.due_outbound_prefix(NOW + 1, 2).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].outbox_id, outbox);
        assert!(pending[0].record == commit.record && pending[0].recovery == commit.recovery);
        assert_eq!(pending[0].shard_path, commit.shard_path);
        assert_eq!(alice.bodies(CONV), ["hello", BODY]);

        // The next record can be staged, but cannot overtake the durable one.
        let following = alice.send_to(&rule, &[&bob.bundle], CONV, "after", "next", NOW + 2);
        alice = a.restart(alice);
        assert!(alice.db.due_outbound_prefix(NOW + 2, 2).unwrap() == pending);
        alice.db.ack_outbound(outbox).unwrap();
        alice = a.restart(alice);
        let ready = alice.db.due_outbound_prefix(NOW + 2, 2).unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].outbox_id, following.outbox_id);

        // A later shard can still arrive first. Persist the skipped key and
        // then fail late in the earlier record's receive transaction.
        assert_eq!(
            indexed(&bob.receive(&rule, &ready[0].record, &directory)),
            Some(("after", false))
        );
        let earlier = &pending[0].record;
        let before = b.snapshot();
        fail_write(&b.mail, "AFTER INSERT ON processed", || {
            bob.try_receive_at(&rule, earlier, &directory, NOW)
        });
        bob = b.restart(bob);
        assert!(
            b.snapshot() == before,
            "a failed open consumed a skipped tag or changed mail"
        );
        assert!(bob.probe(&rule, earlier));
        assert_eq!(
            indexed(&bob.receive(&rule, earlier, &directory)),
            Some(("durable", false))
        );
        let committed = b.snapshot();
        bob = b.restart(bob);
        assert!(!bob.probe(&rule, earlier));
        assert!(bob.receive(&rule, earlier, &directory).is_empty());
        assert!(bob
            .receive(&rule, &rewrap(earlier, &rule), &directory)
            .is_empty());
        assert!(
            b.snapshot() == committed,
            "replay altered the receive state"
        );
        assert_eq!(bob.bodies(CONV), ["hello", BODY, "next"]);
        let reply = bob.send_to(&rule, &[&alice.bundle], CONV, "reply", "ok", NOW + 3);
        assert_eq!(
            indexed(&alice.receive(&rule, &reply.record, &directory)),
            Some(("reply", false))
        );
    }
}

#[test]
fn opener_restart_reconciles_both_sides_of_the_channel_commit() {
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let alice = Node::new("alice.epix", &directory);
    let b = Files::new("bob.epix", &directory, &rule, true);
    let mut bob = b.open();
    let first = alice
        .send_to(&rule, &[&bob.bundle], CONV, "Hi", "once", NOW)
        .record;
    let id = record_id(first["sign"].as_str().unwrap());
    let unpacked =
        epix_envelope::multislot::unpack_ct(&base64_decode(first["ct"].as_str().unwrap())).unwrap();
    let local = bob.local();
    let (tag, _) = unpacked
        .tags
        .iter()
        .zip(&unpacked.slots)
        .find(|(tag, slot)| local[0].scan.open(&rule.channel, tag, slot, &[1]).is_some())
        .unwrap();

    // Stop after the durable claim, before any write to the channel file.
    assert_eq!(
        bob.identity_db
            .claim(tag, bob.identity_id, 1, &rule.channel, &id)
            .unwrap(),
        epix_envelope::OpenerClaim::Claimed
    );
    bob = b.restart(bob);
    assert!(bob
        .identity_db
        .claimed_openers(&rule.channel)
        .unwrap()
        .is_empty());
    assert!(!bob.db.is_processed(&id, bob.identity_id).unwrap());
    assert!(bob.sessions(CONV, &alice).is_empty());

    // Step 2 commits, but the ledger cannot yet mark the claim done.
    fail_write(
        &b.identity,
        "BEFORE UPDATE OF state ON consumed_opener",
        || bob.try_receive_at(&rule, &first, &directory, NOW),
    );
    assert!(bob.db.is_processed(&id, bob.identity_id).unwrap());
    assert_eq!(
        bob.identity_db
            .claimed_openers(&rule.channel)
            .unwrap()
            .len(),
        1
    );
    bob = b.restart(bob);
    assert!(bob
        .identity_db
        .claimed_openers(&rule.channel)
        .unwrap()
        .is_empty());
    assert_eq!(
        bob.identity_db
            .claim(tag, bob.identity_id, 1, &rule.channel, &id)
            .unwrap(),
        epix_envelope::OpenerClaim::Done
    );
    assert!(bob.receive(&rule, &first, &directory).is_empty());
    assert_eq!(
        bob.receive(&rule, &rewrap(&first, &rule), &directory),
        [ProcessOutcome::AlreadyProcessed]
    );
    assert_eq!(bob.bodies(CONV), ["once"]);
    assert_eq!(bob.sessions(CONV, &alice).len(), 1);
}

#[test]
fn encrypted_control_restarts_preserve_the_budget_and_both_receive_windows() {
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let mut a = Files::new("alice.epix", &directory, &rule, true);
    let mut b = Files::new("bob.epix", &directory, &rule, true);
    let mut sender = a.open();
    let mut receiver = b.open();
    let mut now = NOW;
    for body in ["one", "two"] {
        let mail = sender.send_to(&rule, &[&receiver.bundle], CONV, "Hi", body, now);
        assert!(indexed(&receiver.receive_at(&rule, &mail.record, &directory, now)).is_some());
        sender.db.ack_outbound(mail.outbox_id).unwrap();
        std::mem::swap(&mut sender, &mut receiver);
        now += 1;
    }

    let mut published_windows = 0;
    for budget in (1..=MAX_CONTROL_HOPS).rev() {
        now += 5 * 60_000 + 1;
        let (candidate, remaining) = sender.db.control_candidates(now, 1).unwrap().pop().unwrap();
        assert_eq!(remaining, budget);
        let control = prepare_control(&sender.engine, &candidate, remaining, &rule, now, now, None)
            .unwrap()
            .commit;
        let advance = &control.sessions[0];
        if !advance.recv_tags.is_empty() {
            // A locally emitted Braid key changes the private receive window
            // on send. Roll back after the outbox and control marker exist.
            published_windows += 1;
            let before = a.snapshot();
            fail_write(&a.mail, "AFTER INSERT ON outbound_control", || {
                sender.db.commit_outbound_control(&control, now)
            });
            sender = a.restart(sender);
            assert!(a.snapshot() == before);
            assert!(
                sender.db.control_candidates(now, 1).unwrap().is_empty(),
                "lease survived"
            );
        }
        let (id, _) = sender.db.commit_outbound_control(&control, now).unwrap();
        sender = a.restart(sender);
        assert!(sender.db.is_outbound_control(id).unwrap());
        assert!(sender.db.session_ratchet(candidate.session_id).unwrap() == advance.ratchet_after);
        if !advance.recv_tags.is_empty() {
            let conn = Connection::open(&a.mail).unwrap();
            let mut query = conn
                .prepare("SELECT n,tag FROM expected_tag WHERE session_id=?1 ORDER BY n,tag")
                .unwrap();
            let actual = query
                .query_map([candidate.session_id], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<(u32, Vec<u8>)>>>()
                .unwrap();
            let mut expected = advance.recv_tags.clone();
            expected.sort_unstable();
            assert!(actual == expected, "missing or stale receive tags");
        }
        let due = sender.db.due_outbound_prefix(now, 2).unwrap();
        assert_eq!(due.len(), 1);
        assert!(due[0].record == control.record);
        let record = &due[0].record;
        if !advance.recv_tags.is_empty() && budget > 1 {
            // The receive-side transaction has already marked the record
            // and replaced the ratchet and tags when it schedules a reply.
            let before = b.snapshot();
            fail_write(
                &b.mail,
                "AFTER UPDATE OF remaining ON ratchet_control",
                || receiver.try_receive_at(&rule, record, &directory, now),
            );
            receiver = b.restart(receiver);
            assert!(b.snapshot() == before);
            assert!(receiver.probe(&rule, record));
        }
        assert_eq!(
            receiver.receive_at(&rule, record, &directory, now),
            [ProcessOutcome::Advanced]
        );
        let committed = b.snapshot();
        receiver = b.restart(receiver);
        assert!(receiver
            .receive_at(&rule, record, &directory, now)
            .is_empty());
        assert!(
            b.snapshot() == committed,
            "control replay changed the reply budget or keys"
        );
        sender.db.ack_outbound(id).unwrap();
        std::mem::swap(&mut sender, &mut receiver);
        std::mem::swap(&mut a, &mut b);
    }

    assert!(
        published_windows >= 2,
        "both key exchanges must have completed"
    );
    now += 5 * 60_000 + 1;
    for node in [&sender, &receiver] {
        assert!(node.db.control_candidates(now, 1).unwrap().is_empty());
        assert_eq!(node.bodies(CONV), ["one", "two"]);
    }
    let mail = sender.send_to(&rule, &[&receiver.bundle], CONV, "after", "three", now);
    assert_eq!(
        indexed(&receiver.receive_at(&rule, &mail.record, &directory, now)),
        Some(("after", false))
    );
    assert_eq!(receiver.bodies(CONV), ["one", "two", "three"]);
}
