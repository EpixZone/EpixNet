//! Drive the same delayed, budgeted replies as the worker, with a fixed clock.
//! Only pool records pass between devices.

use super::*;
use epix_envelope::{
    prepare_control, MailOrigin, OutboundCommit, MAX_CONTROL_HOPS, SENT_COPY_IN, SENT_COPY_OUT,
};

const CONV: [u8; 16] = [0x35; 16];
const STEP: i64 = 5 * 60_000 + 1;

fn mailbox(node: &Node) -> Value {
    let db = &node.db;
    let id = node.identity_id;
    json!({
        "counts": db.thread_and_message_counts().unwrap(),
        "threads": db.threads(id, "inbox", 0, 10).unwrap(),
        "messages": db.messages(id, &hex::encode(CONV)).unwrap(),
        "unread": db.unread_count(id).unwrap(),
        "notification": db.mobile_mail_batch().unwrap(),
    })
}

/// Alice and Bob have both deliberately used the same session. Before Bob
/// responds to the opener, he must emit nothing, even after the jitter window.
fn conversation(directory: &Directory, rule: &PoolRule) -> (Node, Node) {
    let alice = Node::new("alice.epix", directory);
    let bob = Node::new("bob.epix", directory);
    let first = alice.send_to(rule, &[&bob.bundle], CONV, "Hi", "hello", NOW);
    assert_eq!(
        indexed(&bob.receive(rule, &first.record, directory)),
        Some(("Hi", true))
    );
    assert!(bob
        .db
        .control_candidates(NOW + 90_001, 1)
        .unwrap()
        .is_empty());
    let reply = bob.send_to(rule, &[&alice.bundle], CONV, "Re", "reply", NOW + 100_000);
    let got = alice.receive_at(rule, &reply.record, directory, NOW + 100_000);
    assert_eq!(indexed(&got), Some(("Re", false)));
    assert!(alice
        .db
        .control_candidates(NOW + 100_001, 1)
        .unwrap()
        .is_empty());
    (alice, bob)
}

fn due(node: &Node, rule: &PoolRule, now: i64, budget: u8, prefix: &str) -> OutboundCommit {
    let batch = node.db.control_candidates(now, 2).unwrap();
    let [(session, remaining)] = batch.as_slice() else {
        panic!("expected exactly one due session, got {}", batch.len());
    };
    assert_eq!(session.conv_id, format!("{prefix}{}", hex::encode(CONV)));
    assert_eq!(*remaining, budget);
    assert!(node.db.control_candidates(now, 1).unwrap().is_empty());
    let send = prepare_control(&node.engine, session, *remaining, rule, now, now, None).unwrap();
    assert!(send.commit.sent.is_none());
    assert_eq!(send.commit.record.as_object().unwrap().len(), 7);
    assert_eq!(
        base64_decode(send.commit.record["ct"].as_str().unwrap()).len(),
        20_480
    );
    send.commit
}

fn stage(node: &Node, commit: &OutboundCommit) {
    let (outbox, _) = node
        .db
        .commit_outbound_control(commit, commit.created_ms)
        .unwrap();
    assert!(node.db.outbound_pending(outbox).unwrap());
    assert!(node
        .db
        .commit_outbound_control(commit, commit.created_ms)
        .is_err());
}

/// Every response is an ordinary padded record. Each authentic step advances
/// just once. Neither device may replenish the budget with controls alone.
fn exchange<'a>(
    mut sender: &'a Node,
    mut recipient: &'a Node,
    rule: &PoolRule,
    directory: &Directory,
    mut prefixes: [&str; 2],
) -> i64 {
    let mut now = NOW;
    for budget in (1..=MAX_CONTROL_HOPS).rev() {
        now += STEP;
        let control = due(sender, rule, now, budget, prefixes[0]);
        stage(sender, &control);
        let record = &control.record;
        let got = recipient.receive_at(rule, record, directory, now);
        assert_eq!(
            got,
            [ProcessOutcome::Advanced],
            "remaining before send: {budget}"
        );
        assert!(recipient
            .receive_at(rule, record, directory, now)
            .is_empty());
        std::mem::swap(&mut sender, &mut recipient);
        prefixes.swap(0, 1);
    }
    now += STEP;
    for node in [sender, recipient] {
        assert!(node.db.control_candidates(now, 1).unwrap().is_empty());
    }
    now
}

#[test]
fn replies_are_bounded_invisible_and_leave_the_conversation_usable() {
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let (alice, bob) = conversation(&directory, &rule);
    let before = [mailbox(&alice), mailbox(&bob)];
    let now = exchange(&alice, &bob, &rule, &directory, ["", ""]);
    assert_eq!([mailbox(&alice), mailbox(&bob)], before);

    let next = alice.send_to(&rule, &[&bob.bundle], CONV, "Again", "after rotation", now);
    let got = bob.receive_at(&rule, &next.record, &directory, now);
    assert_eq!(indexed(&got), Some(("Again", false)));
    assert_eq!(bob.bodies(CONV), ["hello", "reply", "after rotation"]);
    assert_eq!(bob.sessions(CONV, &alice).len(), 1);
}

fn copy(sender: &Node, sibling: &Node, rule: &PoolRule, now: i64, body: &str) -> Value {
    let origin = MailOrigin {
        source_id: hex::encode(rand32()),
        sent_ms: now,
    };
    epix_envelope::send(
        &sender.db,
        &sender.engine,
        &SendRequest {
            identity_id: sender.identity_id,
            id_secret: &sender.secret,
            my_xid: &sender.xid,
            my_inst: &sender.inst,
            members: &[sender.xid.clone(), "bob.epix".into()],
            dests: &[Dest::open(&sender.engine, &sibling.bundle).unwrap()],
            conv_id: CONV,
            subject: "sent",
            body,
            now_ms: now,
            next_attempt_ms: now,
            rule,
            record_own: true,
            mail_origin: Some(&origin),
            rln_prover: None,
        },
    )
    .unwrap()
    .record
}

#[test]
fn sibling_replies_reverse_the_same_copy_session_without_creating_more_mail() {
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let phone = Node::new("alice.epix", &directory);
    let desktop = Node::new("alice.epix", &directory);
    let first = copy(&phone, &desktop, &rule, NOW, "one");
    assert_eq!(
        indexed(&desktop.receive(&rule, &first, &directory)),
        Some(("sent", true))
    );
    assert_eq!(desktop.bodies(CONV), ["one"]);
    let before = [mailbox(&phone), mailbox(&desktop)];
    let now = exchange(
        &desktop,
        &phone,
        &rule,
        &directory,
        [SENT_COPY_IN, SENT_COPY_OUT],
    );
    assert_eq!([mailbox(&phone), mailbox(&desktop)], before);

    let second = copy(&phone, &desktop, &rule, now, "two");
    let got = desktop.receive_at(&rule, &second, &directory, now);
    assert_eq!(indexed(&got), Some(("sent", false)));
    assert_eq!(desktop.bodies(CONV), ["one", "two"]);
    assert_eq!(desktop.db.unread_count(desktop.identity_id).unwrap(), 0);
}

#[test]
fn new_mail_wins_a_race_with_an_uncommitted_control() {
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let (alice, bob) = conversation(&directory, &rule);
    let now = NOW + STEP;
    let stale = due(&alice, &rule, now, MAX_CONTROL_HOPS, "");
    let count = alice.db.outbox_status(None).unwrap().0;
    let next = bob.send_to(&rule, &[&alice.bundle], CONV, "News", "more", now);
    assert_eq!(
        indexed(&alice.receive_at(&rule, &next.record, &directory, now)),
        Some(("News", false)),
    );
    assert!(alice.db.commit_outbound_control(&stale, now).is_err());
    assert_eq!(alice.db.outbox_status(None).unwrap().0, count);
    let fresh = due(&alice, &rule, now + STEP, MAX_CONTROL_HOPS, "");
    stage(&alice, &fresh);
    assert_eq!(
        bob.receive_at(&rule, &fresh.record, &directory, now + STEP),
        [ProcessOutcome::Advanced],
    );
}

#[test]
fn a_delayed_control_may_cross_mail_without_reverting_or_skipping_it() {
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let (alice, bob) = conversation(&directory, &rule);
    let now = NOW + STEP;
    let delayed = due(&alice, &rule, now, MAX_CONTROL_HOPS, "");
    stage(&alice, &delayed);
    let crossing = bob.send_to(&rule, &[&alice.bundle], CONV, "Cross", "in flight", now);
    let got = alice.receive_at(&rule, &crossing.record, &directory, now);
    assert_eq!(indexed(&got), Some(("Cross", false)));
    let newer = alice.send_to(
        &rule,
        &[&bob.bundle],
        CONV,
        "Newer",
        "received first",
        now + 1,
    );
    let got = bob.receive_at(&rule, &newer.record, &directory, now + 1);
    assert_eq!(indexed(&got), Some(("Newer", false)));
    assert_eq!(
        bob.receive_at(&rule, &delayed.record, &directory, now + 2),
        [ProcessOutcome::Advanced],
    );
    assert_eq!(
        bob.bodies(CONV),
        ["hello", "reply", "in flight", "received first"]
    );
    assert!(alice
        .db
        .control_candidates(now + STEP, 1)
        .unwrap()
        .is_empty());
}

#[test]
fn replacing_the_cover_body_cannot_consume_a_control_tag() {
    use base64::Engine as _;
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let (alice, bob) = conversation(&directory, &rule);
    let now = NOW + STEP;
    let control = due(&alice, &rule, now, MAX_CONTROL_HOPS, "");
    stage(&alice, &control);
    let mut tampered = control.record.clone();
    let mut ct = base64_decode(tampered["ct"].as_str().unwrap());
    *ct.last_mut().unwrap() ^= 0x80;
    tampered["ct"] = json!(base64::engine::general_purpose::STANDARD.encode(ct));
    let forged = rewrap(&tampered, &rule);
    assert!(bob.receive_at(&rule, &forged, &directory, now).is_empty());
    assert!(bob.db.control_candidates(now + STEP, 1).unwrap().is_empty());
    assert_eq!(
        bob.receive_at(&rule, &control.record, &directory, now + STEP),
        [ProcessOutcome::Advanced],
    );
}

#[test]
fn a_sibling_control_waits_for_chain_confirmation_before_advancing() {
    let directory = Directory::default();
    let rule = rule_for(&channel_address());
    let phone = Node::new("alice.epix", &directory);
    let desktop = Node::new("alice.epix", &directory);
    let first = copy(&phone, &desktop, &rule, NOW, "one");
    desktop.receive(&rule, &first, &directory);
    let now = NOW + STEP;
    let reply = due(&desktop, &rule, now, MAX_CONTROL_HOPS, SENT_COPY_IN);
    stage(&desktop, &reply);
    let record = &reply.record;
    let outcomes = phone.scan_as(
        &rule,
        std::slice::from_ref(record),
        &directory,
        &Cell::new(0),
        None,
    );
    assert_eq!(outcomes, [ProcessOutcome::DeferredSentCopy]);
    assert!(phone
        .db
        .control_candidates(now + STEP, 1)
        .unwrap()
        .is_empty());
    assert_eq!(
        phone.receive_at(&rule, record, &directory, now + STEP),
        [ProcessOutcome::Advanced],
    );
}
