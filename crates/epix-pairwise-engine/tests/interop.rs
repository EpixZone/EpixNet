//! Two devices that talk only through the engine interface and the wire: the
//! bundle one publishes, and the `(tag, slot)` pairs they exchange.

use epix_envelope::{Engine, HeldPrekey, IdentitySecret, SLOT_LEN, SLOT_PAYLOAD};
use epix_pairwise_engine::PairwiseEngine;
use serde_json::{json, Value};
use std::collections::HashMap;

const CHANNEL: &str = "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa";

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

struct Device {
    id: IdentitySecret,
    inst: [u8; 16],
    bundle: Value,
    held: Vec<HeldPrekey>,
}

fn device(e: &PairwiseEngine, xid: &str, pk_idx: u32, exp: i64) -> Device {
    let id = IdentitySecret::new(rand32());
    let mut inst = [0u8; 16];
    inst.copy_from_slice(&rand32()[..16]);
    let secret = e.new_prekey(&id, &rand32(), pk_idx);
    let mut bundle = e.build_bundle(&id, xid, &secret, pk_idx, exp, &inst);
    let key = epix_crypt::new_seed();
    bundle["auth"] = json!(epix_crypt::privatekey_to_address(&key).unwrap());
    let payload = e.bundle_auth_payload(&bundle).unwrap();
    bundle["auth_sig"] = json!(epix_crypt::sign_keccak(&payload, &key).unwrap());
    assert!(e.verify_bundle(&bundle));
    let info = e.bundle_info(&bundle).unwrap();
    assert_eq!(info.ik, e.identity_key(&id));
    assert_eq!((info.pk_idx, info.exp, info.inst), (pk_idx, exp, inst));
    assert_eq!(info.incarnation, e.incarnation_tag(&inst));
    Device {
        held: vec![HeldPrekey {
            pk_idx,
            secret,
            bundle_hash: info.hash,
        }],
        id,
        inst,
        bundle,
    }
}

fn payload(fill: u8) -> [u8; SLOT_PAYLOAD] {
    [fill; SLOT_PAYLOAD]
}

#[test]
fn two_devices_open_a_thread_and_keep_talking() {
    let e = PairwiseEngine;
    let (alice, bob) = (
        device(&e, "alice.epix", 1, 3000),
        device(&e, "bob.epix", 5, 3004),
    );

    let begun = e
        .begin_session(&alice.id, &alice.inst, &bob.bundle, CHANNEL, 42)
        .unwrap();
    let facts = e.session_facts(&begun.session).unwrap();
    assert!(facts.initiator);
    assert_eq!(facts.hs_ms, 42);
    assert_eq!(facts.initiator_ik, e.identity_key(&alice.id));
    assert_eq!(facts.peer_incarnation, e.incarnation_tag(&bob.inst));

    let opener = e.seal_slot(&begun.session, &payload(1)).unwrap();
    assert!(opener.first_contact);
    assert_eq!(opener.slot.len(), SLOT_LEN);

    let scan = e.first_contact_scan(&bob.id, &bob.held);
    // The generation must be asked for, and the channel must be the one the
    // opener was sealed for.
    assert!(scan.open(CHANNEL, &opener.tag, &opener.slot, &[]).is_none());
    assert!(scan
        .open(CHANNEL, &opener.tag, &opener.slot, &[4])
        .is_none());
    assert!(scan
        .open(
            "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c",
            &opener.tag,
            &opener.slot,
            &[5]
        )
        .is_none());
    let opened = scan
        .open(CHANNEL, &opener.tag, &opener.slot, &[4, 5])
        .unwrap();
    assert_eq!(opened.pk_idx, 5);
    assert_eq!(opened.payload, payload(1));
    assert_eq!(opened.ik_a, e.identity_key(&alice.id));
    assert_eq!(opened.hs_ms, 42);
    assert_eq!(opened.sender_incarnation, e.incarnation_tag(&alice.inst));
    let bob_facts = e.session_facts(&opened.session).unwrap();
    assert!(!bob_facts.initiator);
    assert_eq!(
        (bob_facts.hs_ms, bob_facts.initiator_ik),
        (facts.hs_ms, facts.initiator_ik)
    );

    // A device that is not the recipient opens nothing.
    let carol = device(&e, "carol.epix", 5, 3004);
    let carol_scan = e.first_contact_scan(&carol.id, &carol.held);
    assert!(carol_scan
        .open(CHANNEL, &opener.tag, &opener.slot, &[5])
        .is_none());

    // From here both sides only use tags they registered.
    let mut a_sess = opener.session_after;
    let mut b_sess = opened.session;
    let mut a_tags: HashMap<[u8; 32], u32> =
        begun.recv_tags.iter().map(|(n, t)| (*t, *n)).collect();
    let mut b_tags: HashMap<[u8; 32], u32> = opened
        .next_recv_tags
        .iter()
        .map(|(n, t)| (*t, *n))
        .collect();
    for round in 0..6u8 {
        let reply = e.seal_slot(&b_sess, &payload(10 + round)).unwrap();
        assert!(!reply.first_contact);
        b_sess = reply.session_after;
        let n = a_tags[&reply.tag];
        let got = e.open_slot(&a_sess, n, &reply.tag, &reply.slot).unwrap();
        assert_eq!(got.payload, payload(10 + round));
        assert!(got.peer_holds_session);
        a_sess = got.session_after;
        a_tags.extend(got.next_recv_tags.iter().map(|(n, t)| (*t, *n)));

        let next = e.seal_slot(&a_sess, &payload(50 + round)).unwrap();
        a_sess = next.session_after;
        let n = b_tags[&next.tag];
        let got = e.open_slot(&b_sess, n, &next.tag, &next.slot).unwrap();
        assert_eq!(got.payload, payload(50 + round));
        assert!(got.peer_holds_session);
        b_sess = got.session_after;
        b_tags.extend(got.next_recv_tags.iter().map(|(n, t)| (*t, *n)));
    }
}

#[test]
fn nothing_the_engine_seals_shows_its_payload_or_its_kind() {
    let e = PairwiseEngine;
    let (alice, bob) = (
        device(&e, "alice.epix", 1, 3000),
        device(&e, "bob.epix", 5, 3004),
    );
    let begun = e
        .begin_session(&alice.id, &alice.inst, &bob.bundle, CHANNEL, 1)
        .unwrap();
    let marker = *b"ZXQ1ZXQ1ZXQ1ZXQ1";
    let mut plain = [0u8; SLOT_PAYLOAD];
    plain[..16].copy_from_slice(&marker);
    let opener = e.seal_slot(&begun.session, &plain).unwrap();
    let scan = e.first_contact_scan(&bob.id, &bob.held);
    let opened = scan.open(CHANNEL, &opener.tag, &opener.slot, &[5]).unwrap();
    let reply = e.seal_slot(&opened.session, &plain).unwrap();
    for slot in [&opener.slot, &reply.slot] {
        assert_eq!(slot.len(), SLOT_LEN);
        assert!(!slot.windows(16).any(|w| w == marker));
        // No long run of one byte: a first contact and an established slot
        // are both ciphertext from end to end.
        assert!(!slot.windows(24).any(|w| w.iter().all(|b| *b == w[0])));
    }
}

#[test]
fn a_bad_session_blob_or_an_oversized_payload_is_an_error_not_a_panic() {
    let e = PairwiseEngine;
    assert!(e.session_facts(b"not a session").is_err());
    assert!(e.seal_slot(b"not a session", &payload(1)).is_err());
    assert!(e
        .open_slot(b"not a session", 0, &[0u8; 32], &[0u8; SLOT_LEN])
        .is_err());
    let (alice, bob) = (
        device(&e, "alice.epix", 1, 3000),
        device(&e, "bob.epix", 5, 3004),
    );
    let begun = e
        .begin_session(&alice.id, &alice.inst, &bob.bundle, CHANNEL, 1)
        .unwrap();
    assert!(e
        .seal_slot(&begun.session, &[0u8; SLOT_PAYLOAD + 1])
        .is_err());
    // A bundle that is not a bundle.
    assert!(e
        .begin_session(&alice.id, &alice.inst, &json!({}), CHANNEL, 1)
        .is_err());
    assert!(e.bundle_info(&json!({"v": 3})).is_none());
    assert!(!e.verify_bundle(&json!({"v": 5})));
}

#[test]
fn a_new_session_requires_an_authenticated_v5_bundle() {
    let e = PairwiseEngine;
    let alice = device(&e, "alice.epix", 1, 3000);
    let bob = device(&e, "bob.epix", 5, 3004);
    let start = |bundle: &Value| e.begin_session(&alice.id, &alice.inst, bundle, CHANNEL, 1);
    let mut changed = bob.bundle.clone();
    changed["v"] = json!(4);
    assert!(e.bundle_info(&changed).is_none());
    assert!(start(&changed).is_err());
    changed["v"] = json!(5);
    changed["auth_sig"] = alice.bundle["auth_sig"].clone();
    assert!(start(&changed).is_err());
    changed.as_object_mut().unwrap().remove("auth_sig");
    assert!(start(&changed).is_err());
    assert!(start(&bob.bundle).is_ok());
}
